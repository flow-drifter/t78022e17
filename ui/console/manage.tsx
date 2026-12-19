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
import { createElement, useEffect, useId, useRef, useState, type ReactNode } from "react";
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
    <div role="group" aria-label="Inheritance" className="preset-fields">
      {source}
      {presets.length > 0 && (
        <div className={source ? "field" : "field preset-wide"}>
          <SettingLabel label="Preset" help="Use the preset’s defaults and customise individual settings as needed. Reset an override to follow the preset again." />
          <Choice
            label="Preset"
            value={String(values.preset ?? "")}
            edited={edited}
            onChange={(value) => select(value || undefined)}
            options={[["", "Picket defaults"], ...presets.map((p) => [p.id, p.title] as [string, string])]}
          />
        </div>
      )}
      {values.preset && children}
    </div>
  );
}

function PatternRows({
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
  const list = useRef<HTMLDivElement>(null);
  const label = field.key === "pattern" ? "pattern" : "exclusion";
  function replace(i: number, ...next: string[]) {
    change([...rows.slice(0, i), ...next, ...rows.slice(i + 1)]);
  }
  function add() {
    change([...rows, ""]);
    requestAnimationFrame(() => list.current?.querySelectorAll("input")[rows.length]?.focus());
  }
  return (
    <div className="field pattern-rows" role="group" aria-label={field.label} ref={list}>
      <SettingLabel label={field.label} help={field.help} />
      {rows.map((row, i) => (
        <div className="row" key={i}>
          <input
            aria-label={`${field.label} ${(i + 1)}`}
            {...editMark(!!saved && !saved.includes(row))}
            spellCheck={false}
            value={row}
            onChange={(e) => replace(i, e.target.value)}
            onPaste={(e) => {
              const text = e.clipboardData.getData("text");
              if (!/[\r\n]/.test(text)) return;
              e.preventDefault();
              const lines = text
                .split(/[\r\n]+/)
                .map((v) => v.trim())
                .filter(Boolean);
              if (!lines.length) return;
              const input = e.currentTarget;
              const overwrite = !row || (input.selectionStart === 0 && input.selectionEnd === row.length);
              replace(i, ...(overwrite ? lines : [row, ...lines]));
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
    </div>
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
  const isDns = page === "lookups" && draft.module === "dns";
  const lookupGroups = page === "lookups" ? dnsGroups(data) : undefined;
  const coreProxy = page === "queues" || page === "providers" || page === "lookups";
  const isConsole = page === "secrets" && draft.kind === "UniFi";
  const linked = isConsole && item && data.edges.find((e) => e.connection?.controller.api_key_secret === id);
  const definitions = specs[page].fields
    .map((f) => (isConsole && f.type === "secret" ? { ...f, label: "API key" } : f))
    .map((f) => (item && f.type === "secret" ? { ...f, optional: true, hint: "Leave blank to keep the current version." } : f));
  const fields = definitions
    .filter((f) => !f.when || f.when(draft))
    .map((f): Field => {
      if (page === "groups" && (f.key === "proxy" || f.key === "optimistic" || (f.key === "members" && members.length)))
        return { ...f, section: "Advanced" };
      if (page === "upstreams" && own.preset) return { ...f, section: "Connection details" };
      return f;
    });
  const dependencies = item && kind ? demo.dependencies(page, id) : [];
  const different = (key: string) => JSON.stringify(initial[key]) !== JSON.stringify(own[key]);
  const dirty =
    !item ||
    name !== item.name ||
    (isConsole && different("trust")) ||
    (isDns && JSON.stringify(customRules) !== JSON.stringify(item.rules)) ||
    [...fields.map((f) => f.key), "preset", "configuration", "serviceProtocol", "addressSlot", "exclude"].some(different);
  useEffect(() => onDirty?.(dirty), [dirty, onDirty]);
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
  const filtered = showOverrides && ctx.overridesOnly;
  const visible = filtered ? filteredFields : shown;
  const configuration = visible.filter((f) => !f.section);
  const scopedBundles =
    page === "lookups"
      ? data.bundles
          .filter(
            (b) =>
              !scopeRefusal(b) &&
              !data.profiles.some(
                (p) =>
                  p.trial_bundles?.includes(b.id) &&
                  p.lookup_providers?.some((a) => a.provider === id && a.timing === "before_answer"),
              ),
          )
          .sort((a, b) => Number(b.purpose === "lookup_scope") - Number(a.purpose === "lookup_scope"))
      : [];
  const included = members.filter((m) => !m.left_out).map((m) => m.slot);
  function update(key: string, value?: string | string[]) {
    const next = { ...own };
    if (value === undefined) Reflect.deleteProperty(next, key);
    else next[key] = value;
    if (key === "trigger" && value === undefined) {
      delete next.cron;
      delete next.queue;
    }
    if (key === "kind") delete next.value;
    if (key === "pin" && typeof value === "string" && value.includes("-----BEGIN") && !pemProblem(value, false)) {
      const certificate = rootCertificate(value);
      if ("der" in certificate && certificate.der[0] === 0x30) {
        void derFingerprint(certificate.der).then((hash) => {
          if (hash) set((current) => (current.pin === value ? { ...current, pin: hash.slice("SHA256:".length) } : current));
        });
      }
    }
    if (key === "module" && value !== "dns") delete next.preset;
    if (key === "source") {
      if (value === "GitHub") next.pattern = ["*.txt"];
      for (const field of ["preset", "url", "repo", "branch"]) Reflect.deleteProperty(next, field);
    }
    if (key === "serviceProtocol" || key === "configuration") delete next.exclude;
    if (key === "preset") {
      if (page === "upstreams" && value) delete next.operator;
      if (page === "lookups" && value === "cloudflare-security") next.group = "cloudflare-security";
      if (page === "lookups" && value === "quad9" && own.preset === "cloudflare-security" && own.group === "cloudflare-security") next.group = "quad9";
      delete next.configuration;
      delete next.serviceProtocol;
      delete next.addressSlot;
      delete next.exclude;
    }
    if (key === "transport" && value && !own.preset) {
      next.port = value === "DoH" ? "443" : value === "DoT" ? "853" : "53";
      if (next.port === baseline.port) delete next.port;
      if (value === "DoH" && !next.path) next.path = "/dns-query";
    }
    set(next);
  }
  function save() {
    if (problem) throw Error(problem);
    if (page === "upstreams" && !isIpAddress(String(draft.ip))) throw Error("Enter an IPv4 or IPv6 address.");
    if (page === "zones" && data.zones.some((z) => z.id !== id && z.values.zone === draft.zone))
      throw Error("That domain already has a forward zone.");
    if (page === "lookups" && draft.module === "http_json") {
      const template = String(draft.url).trim();
      const url = URL.parse(template);
      if (
        !url ||
        url.protocol !== "https:" ||
        url.username ||
        url.password ||
        !/^https:\/\/[^/?#{}]+[/?][^#]*\{domain\}/.test(template)
      )
        throw Error("Enter an HTTPS URL with {domain} in the path or query.");
      const verdictPath = String(draft.path ?? "").trim();
      if (!verdictPath.startsWith("$")) throw Error("Start the verdict path with $.");
      if (![draft.block, draft.clean].some((v) => String(v ?? "").trim())) throw Error("Enter a Block if or Clean if condition.");
    }
    const values = { ...own };
    for (const field of definitions) {
      if (field.when && !field.when(draft)) {
        Reflect.deleteProperty(values, field.key);
        continue;
      }
      const value = draft[field.key];
      if (field.type === "patterns") {
        const rows = Array.isArray(value) ? value.map((v) => v.trim()).filter(Boolean) : [];
        if (!field.optional && !rows.length) throw Error("Add at least one file pattern.");
        values[field.key] = [...new Set(rows)];
        continue;
      }
      if (field.key === "members" && included.length && !value?.length) continue;
      if (field.type !== "toggle" && !field.optional && (!value || !value.length || !String(value).trim()))
        throw Error("Enter a value for " + field.label + ".");
      if (field.key === "operator" && !providerName.test(String(value).trim()))
        throw Error("Use 1 to 64 letters, digits, dots, underscores or hyphens for DNS provider.");
      if (field.key === "blockTTL" || field.key === "cleanTTL") {
        const seconds = parseDuration(String(value));
        if (seconds === null || !Number.isInteger(seconds) || seconds > MAX_TTL_S)
          throw Error(field.label + " must be a whole number of seconds from 0s to 30d, e.g. 6h.");
      }
      if ((field.key === "schedule" || field.key === "cron") && !parseCron(String(value)))
        throw Error("Enter a valid five-field UTC schedule.");
      if (field.ref && value && ![value].flat().every((k) => data[required(field.ref, "reference")].some((r) => r.id === k)))
        throw Error("Select an existing " + field.label + ".");
      if (typeof value === "string" && Object.hasOwn(own, field.key)) {
        if (field.key === "branch" && !value.trim()) delete values.branch;
        else values[field.key] = value.trim();
      }
    }
    if (page === "providers") {
      validateHeader(values);
      if (draft.source === "HTTP") {
        const url = URL.parse(String(draft.url));
        if (!url || url.protocol !== "https:" || url.username || url.password)
          throw Error("Enter an HTTPS download URL without credentials.");
      } else if (!/^[^/\s]+\/[^/\s]+$/.test(String(draft.repo))) throw Error("Enter a GitHub repository as owner/repository.");
    }
    if (page === "lookups") validateLookup(data, { ...baseline, ...values }, customRules ?? presetRules);
    if (isConsole) {
      const url = URL.parse(String(values.url));
      if (!url || url.protocol !== "https:" || url.href !== url.origin + "/")
        throw Error("Use https://host with an optional port and no path or credentials.");
      values.url = url.origin;
      if (values.pin) {
        values.pin = String(values.pin)
          .replace(/^sha-?256[:=]\s*/i, "")
          .replaceAll(":", "")
          .toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(values.pin))
          throw Error("Paste one PEM certificate or a SHA-256 fingerprint with 64 hexadecimal digits.");
      }
    }
    if (dependency?.coreRequired && draft.core !== "Yes") throw Error("This proxy must be reachable from Core.");
    if (page === "groups" || page === "upstreams" || page === "zones" || page === "proxies") {
      const proposed = { ...data, [page]: [...data[page].filter((row) => row.id !== id), { id, name, values: draft }] };
      const routes = page === "groups"
        ? { ...proposed, upstreams: [...data.upstreams.filter((u) => u.owner !== id), ...groupServers(id, draft)] }
        : proposed;
      validateDnsGroups(routes, data.settings.settings);
      if (dependency?.lookup && !dnsGroups(routes).lookup.some((g) => g.id === id))
        throw Error("Choose a group reachable from Core with up to eight upstreams.");
      if (dependency?.encrypted) {
        const reason = dnsGroups(routes).unavailable(id, dependency.independent);
        if (reason) throw Error(reason + ". Choose an encrypted group reachable from Core.");
      }
    }
    validateConnection(page, id, values, data);
    delete values.value;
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
    if (extraServers) f = { ...f, label: "Servers outside the preset", empty: "None" };
    const value = String(draft[f.key] ?? "");
    const change = (v: string | string[]) => update(f.key, v);
    const edited = !!item && different(f.key);
    if (f.key === "operator") {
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
    if (f.key === "reachableEdges")
      return (
        <div key={f.key} className="field">
          {f.label}
          <MembershipChoices
            title={f.label}
            options={data.edges.map((e) => ({ id: e.id, name: e.name, label: <GatewayLabel data={data} edge={e.id} /> }))}
            selected={(draft.reachableEdges as string[] | undefined) ?? []}
            select={change}
            edited={edited}
          />
        </div>
      );
    if (f.key === "pattern" || f.key === "omit")
      return (
        <PatternRows key={f.key} field={f} rows={draft[f.key] ?? []} saved={item && (initial[f.key] ?? [])} change={change} />
      );
    if (f.key === "schedule" || f.key === "trigger") {
      const feed = f.key === "trigger";
      return (
        <Schedule
          key={f.key}
          label={f.label}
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
    if (f.type === "toggle")
      return (
        <Toggle
          inline={!showLabel}
          help={f.help}
          key={f.key}
          label={f.label}
          value={value === "Yes"}
          onChange={(v) => change(yes(v))}
          edited={edited}
        />
      );
    if (f.ref || f.options || f.type === "bundles") {
      const ref = f.type === "bundles" ? "bundles" : f.ref;
      const target = f.ref;
      const create = target === "groups" || target === "proxies" || target === "stores" || target === "secrets" || target === "queues" ? {
        page: target,
        open: ctx.createDependency,
        encrypted: f.key === "dnsGroup",
        lookup: page === "lookups" && f.key === "group",
        coreRequired: target === "proxies" && coreProxy,
      } : undefined;
      const rows =
        f.type === "bundles"
          ? scopedBundles
          : f.ref
            ? data[f.ref].filter(
                (r) =>
                  !r.owner &&
                  !(f.ref === "proxies" && coreProxy && r.values.core !== "Yes") &&
                  !(f.ref === "secrets" && r.values.kind === "UniFi") &&
                  (f.key !== "group" || !lookupGroups || lookupGroups.lookup.includes(r)),
              )
            : (f.options ?? []).map((id) => ({ id, name: id }));
      const options: [string, string][] = rows.map((r) => [r.id, r.name]);
      if (f.optional) options.unshift(["", f.empty ?? (f.ref === "stores" ? "Mozilla roots" : "None")]);
      return (
        <div key={f.key} className="field">
          {showLabel && <SettingLabel label={f.label} help={f.help} />}
          {f.many ? (
            <MembershipChoices
              title={f.label}
              ordered={f.key === "servers"}
              showAll={!!f.options}
              options={rows}
              selected={(draft[f.key] as string[] | undefined) ?? []}
              select={change}
              edited={edited}
              summary={draft[f.key]?.length ? undefined : f.empty}
              openRecord={!dirty && ref ? (key) => go.link(ref, key) : undefined}
            />
          ) : options.length || create ? (
            <Choice
              create={create}
              unavailable={f.key === "dnsGroup" ? lookupGroups?.unavailable : undefined}
              label={f.label}
              value={value}
              options={options}
              onChange={change}
              edited={edited}
              inherited={f.optional ? undefined : (f.empty ?? "Choose…")}
            />
          ) : (
            <Note>Create a record in {catalogPages[required(f.ref, "reference")]} first.</Note>
          )}
          {extraServers && value && <small>These servers can also receive queries sent to this group.</small>}
        </div>
      );
    }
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
            type={f.type === "secret" ? "password" : (f.type ?? "text")}
            placeholder={f.placeholder}
            autoComplete={f.type === "secret" ? "new-password" : "off"}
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
  function renderField(f: Field) {
    if (f.key === "access" || f.key === "accessSecret" || (isConsole && (f.key === "trust" || f.key === "pin"))) {
      const key = isConsole ? "trust" : "accessSecret";
      const stored = f.key === key;
      const title = isConsole ? "Console certificate" : f.label;
      return (
        <div key={key} className="field">
          <div className="source-heading">
            <SettingLabel label={title} help={isConsole
              ? "PEM pins this specific console certificate. CA uses a trust store to verify the certificate and the name or IP address in the console URL."
              : "Text saves the identifier here. Secret uses the value of a saved credential."} />
            <div className="segments" role="group" aria-label={isConsole ? "Certificate verification" : title + " source"}>
              <button type="button" aria-pressed={!stored} onClick={() => update(key)}>
                {isConsole ? "PEM" : "Text"}
              </button>
              <button type="button" aria-pressed={stored} onClick={() => update(key, draft[key] ?? initial[key] ?? "")}>
                {isConsole ? "CA" : "Secret"}
              </button>
            </div>
          </div>
          {control(f, false)}
        </div>
      );
    }
    const source = sources[f.key];
    if (!source) return control(f);
    const inherited = baseline[f.key];
    const saved = Array.isArray(inherited)
      ? inherited.map((k) => (f.type === "bundles" ? (data.bundles.find((b) => b.id === k)?.name ?? k) : k)).join(", ") ||
        (f.empty ?? "None")
      : inherited || f.empty || (f.key === "trust" ? "Mozilla roots" : "Not set");
    return (
      <InheritedField
        key={f.key}
        label={f.label}
        help={f.help}
        source={source}
        baseline={saved}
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
        unsaved={
          item
            ? dirty
            : name !== (copy ? copy.name + " copy" : "") ||
              JSON.stringify(own) !== JSON.stringify(initial) ||
              JSON.stringify(customRules) !== JSON.stringify(initialRules)
        }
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
        {kind && (!filtered || (item && name !== item.name)) && (
          <NameCard name={name} saved={item?.name} set={setName}>
            {page === "lookups" &&
              (item ? (
                <div className="meta-row">
                  <span>Module</span>
                  <code>{item.values.module}</code>
                </div>
              ) : (
                control(required(fields.find((f) => f.key === "module"), "module field"))
              ))}
          </NameCard>
        )}
        {(!filtered || configuration.length > 0 || showServers) && (
          <Section title="Configuration" icon={Settings}>
            {!filtered && !layeredPage && <p>{specs[page].description}</p>}
            {layeredPage && !filtered && (
              <PresetFields
                page={page}
                values={own}
                source={page === "providers" && control(required(fields.find((f) => f.key === "source"), "source field"))}
                edited={!!item && different("preset")}
                select={(value) => update("preset", value)}
              >
                {(page === "upstreams" || page === "groups") && (
                  <>
                    {own.preset === "nextdns" && control({ key: "configuration", label: "NextDNS configuration ID" })}
                    {hasTransport(page, own.preset) && (
                      <div className={page === "groups" ? "field preset-wide" : "field"}>
                        <SettingLabel label="Preset transport" help="Choose how to connect to this preset’s DNS servers. DoT uses DNS over TLS and DoH uses DNS over HTTPS." />
                        <Choice
                          label="Preset transport"
                          options={[
                            ["dot", "DoT"],
                            ["doh", "DoH"],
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
                            ["v4a", "Primary IPv4"],
                            ["v4b", "Secondary IPv4"],
                            ["v6a", "Primary IPv6"],
                            ["v6b", "Secondary IPv6"],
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
            {linked && (String(draft.value ?? "").trim() || ["url", "pin", "trust"].some(different)) && (
              <Note severity="warning">
                Changing the console, key or certificate trust pauses assignments and network policies on {linked.name}. Confirm
                them in Networks after the next read.
              </Note>
            )}
            {isConsole && !linked && !dependency && <p>Select this secret in the gateway’s settings under UniFi Devices.</p>}
          </Section>
        )}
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
        {(Object.keys(fieldSections) as (keyof typeof fieldSections)[]).map((title) => {
          const group = visible.filter((f) => f.section === title);
          return (
            group.length > 0 && (
              <SettingsGroup
                title={title}
                key={title}
                icon={fieldSections[title]}
                open={filtered}
                summary={
                  title === "Advanced" && page === "lookups" ? "Timeouts and failures"
                    : title === "File selection"
                    ? fileSummary(draft)
                    : title === "Connection details"
                      ? String(draft.ip ?? "")
                      : page === "proxies" && title === "Authentication and routing"
                        ? draft.protocol === "mTLS tunnel"
                          ? "mTLS"
                          : draft.secret
                            ? "Password"
                            : draft.protocol === "HTTPS"
                              ? "TLS"
                              : "None"
                        : title === "Authentication and routing" && draft.secret
                          ? "Credential"
                          : undefined
                }
              >
                {title === "Verdict cache" && (
                  <p>Use hours or days, e.g. 6h or 1d. Maximum 30d.</p>
                )}
                {group.map(renderField)}
                {title === "File selection" && <p>Patterns select future files. Use Files to remove existing feeds.</p>}
                {title === "Lookup scope" && (
                  <p>Skipped names are never sent to this provider, even if they also match an included bundle.</p>
                )}
                {title === "Authentication and routing" && !!draft.proxy && <p>The proxy resolves the service hostname.</p>}
                {title === "Self-test" && !draft.test && <p>Enter a name to enable scheduled tests and Test now.</p>}
              </SettingsGroup>
            )
          );
        })}
        {item && layeredPage && !filtered && <Duplicate page={page} dirty={dirty} link={ctx.duplicate(id)} />}
      </InlineEdit>
      {item && kind && !filtered && !(page === "groups" && ["cloudflare", "cloudflare-security"].includes(item.id)) && (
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
            .map((key) => [fieldName(page, key), item.values[key]])}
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

  const profiles = data.profiles.filter((p) =>
    page === "groups"
      ? p.upstream_group === item.id
      : page === "zones"
        ? p.forward_zones?.includes(item.id)
        : page === "lookups" && p.lookup_providers?.some((x) => x.provider === item.id),
  );
  const settings = page === "groups" ? groupSettings(data.settings.settings, item.id) : [];
  const gateways = page === "secrets" ? data.edges.filter((e) => e.connection?.controller.api_key_secret === item.id) : [];
  const links = (Object.keys(catalogPages) as Area[]).flatMap((area) =>
    data[area]
      .filter((r) => specs[area].fields.some((f) => f.ref === page && (!f.when || f.when(r.values)) && [r.values[f.key]].flat().includes(item.id)))
      .map((r) => ({ area, r })),
  );
  return (
    <Panels
      tab={ctx.tab}
      setTab={ctx.setTab}
      items={[
        [
          "Overview",
          <>
            {page === "queues" ? (
              <QueueHealth item={item} ctx={ctx} />
            ) : page === "providers" ? (
              <ProviderOverview key={item.id} item={item} ctx={ctx} />
            ) : (
              <>
                {page === "upstreams" && <EndpointHealth item={item} ctx={ctx} />}
                {page === "groups" && <ServerList item={item} ctx={ctx} />}
                {page === "lookups" && <LookupOverview key={item.id} item={item} ctx={ctx} />}
                {page === "proxies" && <ProxyHealth item={item} ctx={ctx} />}
                {page === "stores" && (
                  <Section title="Certificates" action={!!item.certificates?.length && <small>Expires</small>}>
                    {item.certificates?.map((cert, index) => (
                      <div className="certificate-row" key={index}>
                        <bdi>{cert ? escapeControl(cert.subject.replace(/^.*(?:^|, )CN=/, "")) : `Certificate ${index + 1}`}</bdi>
                        {cert ? timestamp(cert.not_after, new Date(cert.not_after).toLocaleDateString("en-GB", { dateStyle: "medium" })) : <small>Requires Core</small>}
                      </div>
                    ))}
                    {item.values.roots === "Yes" && <p>{item.certificates?.length ? "Also includes Mozilla roots." : "Mozilla roots only."}</p>}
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
                        ["Revision", item.values.revision],
                        ["Updated", typeof item.values.updated === "string" ? relativeTime(item.values.updated) : "—"],
                      ]}
                    />
                  </Section>
                )}
              </>
            )}
          </>,
        ],
        ...(page === "providers"
          ? [["Files", <ProviderFiles editing={editing} key={item.id} item={item} ctx={ctx} />] as const]
          : []),
        [
          "Settings",
          <CatalogEditor
            {...props}
            key={page === "providers" ? JSON.stringify([item.values.pattern, item.values.omit]) : item.id}
            onDirty={page === "providers" ? setEditing : undefined}
          />,
        ],
      ]}
    />
  );
}
