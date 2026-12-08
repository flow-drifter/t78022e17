// A feed provider's settings (providers.md §2): where its files come from (the module's own
// form), when it is checked, and which of its files become feeds. The module's settings and the
// trigger are drawn from core's own schema, so a new module or trigger kind needs no change here.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { PlusIcon, Trash2Icon } from "lucide-react";
import { SchemaForm, blockOverride, type FieldOverride, type FieldRenderProps } from "@/components/schema-form/schema-form";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { Explain } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { RichText } from "@/components/patterns/text";
import { ProvenanceAside, liveClass, liveState } from "@/components/patterns/setting-field";
import { humanize } from "@/lib/format";
import { cn } from "@/lib/utils";
import { at, isPlain, keysOf, under } from "@/features/lists/inherit";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { Issue, FeedProviderDef, ModuleInfo } from "@/api/types";
import { defaultFeed, formatRefusal, formatsNote, moduleFormats } from "@/lib/feed-formats";
import { openapiRoot } from "@/lib/openapi";
import { classify, defaultValue, type SchemaObject, type SchemaRoot } from "@/lib/schema";
import type { ListsFormApi } from "@/features/lists/entity-form";
import { NameIdFields } from "@/features/lists/id-field";
import { Setting } from "@/features/lists/settings";
import { ARCHIVE_FORMATS } from "@/lib/terms";
import { ProxyPicker } from "@/features/proxies/proxy-picker";
import { SqsQueueEditor } from "@/features/sqs-queues/sqs-queue-editor";
import { useEntities } from "@/api/queries";
import { TrustStorePicker } from "@/features/trust-stores/trust-store-picker";
import { WithSecretFields } from "@/features/secrets/secret-fields";
import { EXCLUDE_CAP, moduleFacts } from "./data";

export type ProviderForm = ListsFormApi<"feed-providers">;

export const PROVIDER_LABELS: Record<string, string> = {
  name: "Name",
  id: "Id",
  enabled: "Checked",
  module: "Download module",
  config: "The module's settings",
  trigger: "When it is checked",
  proxy: "Proxy",
  trust_store: "Trust store",
  files: "Files taken",
  exclude: "Files excluded",
};

/** Feed settings a `files` entry gives the feeds it adds: any feed setting but its identity. */
const FEED_SETTINGS_HIDDEN = ["id", "name", "provider", "file", "system"];
const FEED_SCHEMA = { $ref: "#/components/schemas/FeedDef" };

/**
 * A `files` entry's feed settings as core takes them (#70): an option of the rule policy or the
 * format options "not set" is left out (the feed inherits the default), never sent as `null`,
 * which core refuses there; a section left empty goes too.
 */
export function withoutUnset(v: Record<string, unknown>): Record<string, unknown> {
  const out = { ...v };
  for (const k of ["rule_policy", "format_options"]) {
    const section = out[k];
    if (!isPlain(section)) continue;
    const kept = Object.fromEntries(Object.entries(section).filter(([, x]) => x !== null && x !== undefined));
    if (Object.keys(kept).length > 0) out[k] = kept;
    else Reflect.deleteProperty(out, k);
  }
  return out;
}
const TRIGGER_SCHEMA = { $ref: "#/components/schemas/Trigger" };

/**
 * The settings a feed is created with: a `files` entry's, or a feed's added by URL. With the
 * provider's module known, the format is one the module writes (core refuses another), and the
 * form says why when that is fewer than every format.
 */
export function FeedTemplateForm({
  value,
  onChange,
  disabled,
  idPrefix,
  module,
  formatError,
}: {
  value: unknown;
  onChange: (v: Record<string, unknown>) => void;
  disabled?: boolean;
  idPrefix: string;
  /** The download module of the provider the feed belongs to, when it is known. */
  module?: ModuleInfo;
  /** Core's problem with the format, shown at the format. */
  formatError?: string | null;
}) {
  const note = formatsNote(module);
  const overrides = React.useMemo<Record<string, FieldOverride> | undefined>(() => {
    if (!note) return undefined;
    const formats = moduleFormats(module);
    return {
      format: ({ id, value: format, onChange: set, disabled: off, error }) => {
        const now = typeof format === "string" ? format : null;
        // A format the module does not write (a provider whose module was changed) stays visible.
        const other = now !== null && !formats.includes(now) ? [{ value: now, label: `${now} (${module?.id} does not write it)` }] : [];
        return (
          <div className="space-y-1">
            <IdSelect
              id={id}
              aria-invalid={error ? true : undefined}
              aria-describedby={`${id}-formats`}
              value={now}
              onChange={(v) => set(v ?? undefined)}
              disabled={off}
              options={[...other, ...formats.map((f) => ({ value: f }))]}
              className="w-full font-mono"
            />
            <p id={`${id}-formats`} className="text-small text-muted-foreground">
              {note}
            </p>
          </div>
        );
      },
    };
  }, [note, module]);
  const errors = React.useMemo(() => (formatError ? { format: formatError } : undefined), [formatError]);
  return (
    <SchemaForm
      schema={FEED_SCHEMA}
      root={openapiRoot}
      value={value ?? defaultFeed(module)}
      onChange={(v) => onChange(withoutUnset((v ?? {}) as Record<string, unknown>))}
      hidden={FEED_SETTINGS_HIDDEN}
      overrides={overrides}
      errors={errors}
      mode="create"
      disabled={disabled}
      idPrefix={idPrefix}
    />
  );
}

const archiveControl: FieldOverride = ({ id, value, onChange, disabled }) => (
  <IdSelect id={id} value={typeof value === "string" ? value : "auto"} options={ARCHIVE_FORMATS} disabled={disabled} onChange={(mode) => onChange(mode ?? "auto")} />
);

/** Whether a module setting is shown as a group of controls (labelled by a span, not for one control), as the schema form decides. */
function isBlock(prop: unknown, root: SchemaRoot): boolean {
  const c = classify(prop as SchemaObject, root);
  if (c.kind === "array") return !["string", "number", "integer"].includes(classify(c.schema.items, root).kind);
  return ["object", "map", "union", "any"].includes(c.kind);
}

/**
 * A module's own settings (its Config JSON Schema). `origin`, in the inheritance mode (#70), says
 * under each top-level setting where its value comes from: the preset, the module's default, or
 * set here with Reset.
 */
export function ModuleConfigForm({
  module,
  value,
  onChange,
  disabled,
  origin,
}: Readonly<{
  module: ModuleInfo | undefined;
  value: unknown;
  onChange: (v: unknown) => void;
  disabled?: boolean;
  /** `required`: the module needs the setting (nothing to reset it to unless a preset gives it). */
  origin?: (key: string, name: string, control: React.ReactNode, required: boolean) => React.ReactNode;
}>) {
  const schema = module?.config_schema as SchemaRoot | undefined;
  const overrides = React.useMemo<Record<string, FieldOverride> | undefined>(() => {
    const out: Record<string, FieldOverride> = module?.id === "http" ? { archive: archiveControl } : {};
    if (!schema || !origin) return Object.keys(out).length ? out : undefined;
    const required = new Set((schema as SchemaObject).required ?? []);
    for (const [key, prop] of Object.entries((schema as SchemaObject).properties ?? {})) {
      const inner = out[key];
      const render = (p: FieldRenderProps) => origin(key, p.label || humanize(key), inner ? inner(p) : p.renderDefault(), required.has(key));
      out[key] = isBlock(prop, schema) ? blockOverride(render) : render;
    }
    return out;
  }, [schema, module, origin]);
  if (!module || !schema) return <SchemaForm schema={{ description: "The module's settings as JSON." }} value={value} onChange={onChange} disabled={disabled} idPrefix="cfg-json" />;
  return (
    <WithSecretFields>
      <SchemaForm overrides={overrides} schema={schema} root={schema} value={value} onChange={onChange} disabled={disabled} idPrefix={`cfg-${module.id}`} />
    </WithSecretFields>
  );
}

/** A module setting's or a trigger's value in words, for what Reset brings back. */
export function valueWords(v: unknown): string {
  if (typeof v === "string") return v || "empty";
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  if (v === null || v === undefined) return "not set";
  if (Array.isArray(v)) return v.length === 0 ? "none" : `${v.length} entries`;
  if (isPlain(v) && typeof v.kind === "string") return triggerWords(v);
  return Object.entries(v as Record<string, unknown>)
    .filter(([, x]) => typeof x === "string" || typeof x === "number" || typeof x === "boolean")
    .map(([k, x]) => `${humanize(k).toLowerCase()} ${String(x)}`)
    .join(", ") || "none";
}

/** A trigger in words: its kind, and its schedule. */
function triggerWords(t: Record<string, unknown>): string {
  const min = typeof t.min_interval === "string" ? `, at most every ${t.min_interval}` : "";
  if (t.kind === "cron") return `cron ${typeof t.cron === "string" ? t.cron : ""}${min}`;
  if (t.kind === "sqs") return `sqs ${typeof t.queue === "string" ? t.queue : ""}${min}`;
  return `dynamic${min}`;
}

/**
 * A setting with where its value comes from (#70): From preset …, Default, or Set here with a
 * Reset that says what it brings back. Set here, it is marked with an accent bar; an inherited one
 * reads muted, and any edit makes it an override.
 */
export function OriginNote({ api, path, name, required, children }: Readonly<{ api: ProviderForm; path: string; name: string; /** The module needs it: without a value from a preset, there is nothing to reset it to. */ required?: boolean; children: React.ReactNode }>) {
  const prov = api.prov(path, valueWords);
  if (!prov || !api.inheritance) return <>{children}</>;
  const resettable = !required || at(api.inheritance.view?.inherited, path) !== undefined;
  const inside = api.inheritance.overrides.filter((p) => under(p, path) && p !== path).map((p) => humanize(keysOf(p.slice(path.length + 1)).join(" ")).toLowerCase());
  const state = liveState(true, prov);
  return (
    <div className={cn("space-y-1", liveClass(state))} data-live={state} data-path={path}>
      {children}
      <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-caption text-muted-foreground" data-slot="origin" data-path={path}>
        <ProvenanceAside label={name} provenance={prov} onReset={resettable ? () => api.reset(path) : undefined} live />
        {prov.source === "override" && inside.length > 0 && <span>({inside.join(", ")})</span>}
        {prov.source === "override" && resettable && prov.inherited === undefined && <span>Without it, the module&apos;s own default applies.</span>}
        {prov.source === "override" && prov.inherited !== undefined && prov.inherited.length > 40 && <span>{`${prov.inheritedFrom ?? "The default"} would be ${prov.inherited}.`}</span>}
      </p>
    </div>
  );
}

export function ProviderBasics({ api }: { api: ProviderForm }) {
  return (
    <FormSection title="Basics">
      {api.creating ? (
        <NameIdFields api={api} nameHelp="What people call the provider. Its feeds are named after it." namePlaceholder="HaGeZi lists" />
      ) : (
        <Setting api={api} spec={{ path: "name", label: "Name", own: true, help: "What people call the provider. Its id never changes.", control: { kind: "text" } }} />
      )}
      <Field {...api.field("proxy")} label="Proxy" help="The proxy handles feed downloads and resolves their destination names. An SQS trigger's requests take its queue's proxy.">
        {(control) => <ProxyPicker {...control} value={api.v.proxy} onChange={(proxy) => api.set("proxy", proxy)} />}
      </Field>
      <Field
        {...api.field("trust_store")}
        label="Trust store"
        help="The certificate authorities its downloads trust, through the proxy's tunnel when it has one."
      >
        {(control) => (
          <TrustStorePicker
            {...control}
            value={api.v.trust_store}
            onChange={(id) => api.set("trust_store", id)}
            purpose="The certificate authorities this provider's downloads trust: beside the public ones, or in their place, as the trust store says."
          />
        )}
      </Field>
      <Setting
        api={api}
        spec={{
          path: "enabled",
          label: PROVIDER_LABELS.enabled ?? "Enabled",
          help: "A provider that is off is not checked, so none of its feeds are downloaded. Bundles keep the entries its feeds had.",
          control: { kind: "switch", on: "On: checked for changes", off: "Off: not checked" },
        }}
      />
    </FormSection>
  );
}

/** Where the files come from: the module and its settings. */
export function ProviderSource({ api, modules }: { api: ProviderForm; modules: ModuleInfo[] | undefined }) {
  const module = modules?.find((m) => m.id === api.v.module);
  const f = api.field("module");
  const pick = (m: string | null) => {
    const mi = modules?.find((x) => x.id === m);
    api.set("module", m ?? "");
    if (api.inheritance) {
      // Live defaults (#70): the other module's settings are inherited (its defaults, as core
      // resolves them); nothing of the old one stays set here, nor a preset of another module.
      api.reset("config");
      if (api.v.preset) api.set("preset", null);
    } else api.set("config", mi ? (defaultValue(mi.config_schema as SchemaRoot, mi.config_schema as SchemaRoot) ?? {}) : {});
    if (api.creating) api.set("files", mi?.fixed_file ? [fileEntry(mi.fixed_file, defaultFeed(mi))] : []);
  };
  const origin = React.useCallback(
    (key: string, name: string, control: React.ReactNode, required: boolean) => (
      <OriginNote api={api} path={`config.${key}`} name={name} required={required}>
        {control}
      </OriginNote>
    ),
    [api],
  );
  return (
    <FormSection
      title="Where its files come from"
      description={api.creating ? undefined : "Changing the module or its settings makes the next check a first check: every file is downloaded again."}
      errors={api.errorsIn(["module", "config"])}
      inherits={!!api.inheritance}
      tally={api.inheritance ? api.tallyIn(Object.keys(((module?.config_schema as SchemaObject | undefined)?.properties ?? {})).map((k) => `config.${k}`)) : undefined}
    >
      <Field id={f.id} label={PROVIDER_LABELS.module} required error={f.error} help="The kind of source: github reads repository files. http reads a file or archive at a URL.">
        {(control) =>
          modules ? (
            <IdSelect
              {...control}
              value={api.v.module || null}
              nullable={api.creating}
              noneLabel="Choose a module"
              className="w-full sm:w-96"
              options={modules.map((m) => ({ value: m.id, label: `${m.id} ${m.lists_files ? "(lists files: patterns allowed)" : "(one file)"}` }))}
              onChange={pick}
            />
          ) : (
            <Input {...control} className="w-full font-mono sm:w-96" value={api.v.module ?? ""} onChange={(e) => api.set("module", e.target.value)} autoComplete="off" />
          )
        }
      </Field>
      {module && (module.config_schema as { description?: string }).description ? (
        <p className="text-small text-muted-foreground">
          <RichText text={(module.config_schema as { description?: string }).description} />
        </p>
      ) : null}
      {api.v.module ? (
        <ModuleConfigForm module={module} value={api.v.config ?? {}} onChange={(c) => api.set("config", c)} origin={api.inheritance ? origin : undefined} />
      ) : (
        <p className="text-body text-muted-foreground">Choose a module first: its settings follow.</p>
      )}
      {api.field("config").error && (
        <p role="alert" className="text-small text-critical-foreground">
          {api.field("config").error}
        </p>
      )}
    </FormSection>
  );
}

/** The SQS queue an `sqs` trigger subscribes to, or a new one. */
function QueuePicker({ id, value, onChange, disabled }: Readonly<{ id: string; value: string; onChange: (v: unknown) => void; disabled: boolean }>) {
  const queues = useEntities("sqs-queues");
  const [creating, setCreating] = React.useState(false);
  return (
    <div className="flex flex-wrap items-center gap-2">
      <IdSelect
        id={id}
        value={value || null}
        nullable
        noneLabel="Choose a queue"
        optionsReady={!queues.isPending}
        disabled={disabled}
        className="w-full sm:w-96"
        options={(queues.data ?? []).map((q) => ({ value: q.id, label: `${q.name} · ${q.queue_url}` }))}
        onChange={(v) => onChange(v ?? "")}
      />
      <Button type="button" variant="outline" size="sm" disabled={disabled} onClick={() => setCreating(true)}><PlusIcon /> New queue</Button>
      <Link to="/sqs-queues" className="text-small underline underline-offset-2">SQS queues</Link>
      {creating && <SqsQueueEditor onClose={() => setCreating(false)} onSaved={(q) => { setCreating(false); onChange(q.id); }} />}
    </div>
  );
}

/** The trigger's `queue` field as a queue picker. */
const queueOverride: FieldOverride = ({ id, value, onChange, disabled }) => (
  <QueuePicker id={id} value={typeof value === "string" ? value : ""} onChange={onChange} disabled={disabled} />
);
const TRIGGER_OVERRIDES: Record<string, FieldOverride> = { queue: queueOverride };

/** When the provider is checked: the trigger, from core's schema, with what each kind means. */
export function ProviderTrigger({ api }: { api: ProviderForm }) {
  return (
    <FormSection
      title="When it is checked"
      description="One check covers every feed of the provider that is on. Whatever is chosen, two checks are never closer together than the shortest time between checks."
      errors={api.errorsIn(["trigger"])}
      inherits={!!api.inheritance}
      tally={api.tallyIn(["trigger"])}
    >
      <OriginNote api={api} path="trigger" name="When it is checked">
        <WithSecretFields>
          <SchemaForm schema={TRIGGER_SCHEMA} root={openapiRoot} value={api.v.trigger ?? { kind: "dynamic" }} onChange={(t) => api.set("trigger", t)} overrides={TRIGGER_OVERRIDES} idPrefix="trigger" />
        </WithSecretFields>
      </OriginNote>
      <Explain>
        dynamic: Picket learns when each feed usually changes and checks shortly after. cron: at fixed times, in UTC. sqs: when a message on an SQS queue matches, and at least as often as the backstop. A match condition is a JSONPath into the message body (an SNS notification&apos;s Message is read in its place), with an optional comparison such as == &quot;malware-domains&quot; or &gt;= 3; every condition must hold. Without conditions, every message counts.
      </Explain>
      {api.field("trigger").error && (
        <p role="alert" className="text-small text-critical-foreground">
          {api.field("trigger").error}
        </p>
      )}
    </FormSection>
  );
}

type FileEntry = NonNullable<FeedProviderDef["files"]>[number];

function fileEntry(match: string, template: Record<string, unknown>): FileEntry {
  const { category, ...feed } = template;
  return { match, feed, ...(category ? { default_category: category as FileEntry["default_category"] } : {}) };
}

/** Which files become feeds: the patterns taken, each with the settings of the feeds it adds, and the files excluded. */
export function ProviderFiles({ api, module, hasListing = false }: { api: ProviderForm; module: ModuleInfo | undefined; hasListing?: boolean }) {
  const files = api.v.files ?? [];
  const fixed = moduleFacts(api.v, module ? [module] : undefined, hasListing).oneFile ? module?.fixed_file : null;
  const set = (i: number, entry: FileEntry) => api.set("files", files.map((f, j) => (j === i ? entry : f)));
  return (
    <div id="files" className="scroll-mt-20">
    <FormSection
      title="Which files become feeds"
      description={
        fixed
          ? "This module's providers have exactly one file, read by one feed. The settings here are the ones its feed is created with."
          : "Each file that matches a pattern here, and none of the excluded ones, is one feed. A pattern may use * for any text within a folder and ** across folders."
      }
      errors={api.errorsIn(["files", "exclude"])}
    >
      {files.length === 0 && <p className="text-body text-muted-foreground">No pattern yet: the provider takes no file. Add one here, or pick single files on its Files tab once it is created.</p>}
      <ol className="space-y-3" aria-label="Files taken">
        {files.map((f, i) => {
          // The entry is one field: core names its problems `files[i]`, and a part of it
          // (`files[i].feed.format`) is said here too (`providerIssueAt`).
          const fid = api.field(`files[${i}]`);
          const compact = !!fixed && files.length === 1 && f.match === fixed;
          const formatError = FORMAT_PROBLEM.exec(fid.error ?? "")?.[1] ?? null;
          return (
            <li key={i} className="space-y-2 rounded-md border p-3 outline-none" {...(compact ? { id: fid.id, tabIndex: -1 } : {})}>
              {compact && fid.error && (
                <p role="alert" className="text-small text-critical-foreground">
                  {fid.error}
                </p>
              )}
              {!compact && (
                <div className="flex flex-wrap items-end gap-2">
                  <Field id={fid.id} label={`Files to take (entry ${i + 1})`} error={fid.error} help="A pattern such as adblock/*.txt, or one file's whole path." className="min-w-0 flex-1">
                    {(control) => <Input {...control} className="w-full font-mono" value={f.match} onChange={(e) => set(i, { ...f, match: e.target.value })} autoComplete="off" spellCheck={false} />}
                  </Field>
                  <Button type="button" variant="ghost" size="sm" onClick={() => api.set("files", files.filter((_, j) => j !== i))} aria-label={`Remove entry ${i + 1}`}>
                    <Trash2Icon /> Remove
                  </Button>
                </div>
              )}
              {/* A problem with the format is shown at the format: the settings open for it. */}
              <details className="rounded-md border bg-muted/20 p-2" open={(!!fixed && api.creating) || formatError !== null}>
                <summary className="cursor-pointer text-body font-medium">Settings of the feeds this adds</summary>
                <p className="my-2 text-small text-muted-foreground">What the list is (its format) and how its rules are kept. A feed already made keeps its own settings: change those on the feed's page.</p>
                <FeedTemplateForm
                  value={{ ...(typeof f.feed === "object" && f.feed !== null ? f.feed : {}), ...(f.default_category ? { category: f.default_category } : {}) }}
                  onChange={(value) => {
                    const { category, ...feed } = value;
                    set(i, { ...f, feed, default_category: category as FileEntry["default_category"] });
                  }}
                  idPrefix={`file-${i}-feed`}
                  module={module}
                  formatError={formatError}
                />
              </details>
            </li>
          );
        })}
      </ol>
      {!fixed && (
        <Button type="button" variant="outline" size="sm" disabled={files.length >= EXCLUDE_CAP} onClick={() => api.set("files", [...files, fileEntry("", defaultFeed(module))])}>
          <PlusIcon /> Add a pattern
        </Button>
      )}
      {!fixed && (
        <Setting
          api={api}
          spec={{
            path: "exclude",
            label: PROVIDER_LABELS.exclude ?? "Excluded files",
            help: `Files never to make feeds of, as patterns. Deleting a feed adds its file here, so it does not come back; removing an entry lets the file become a feed again. At most ${EXCLUDE_CAP}.`,
            control: { kind: "tags", placeholder: "adblock/legacy-*.txt" },
          }}
        />
      )}
      {!api.creating && !fixed && <Explain>Saving a change that stops taking a file deletes that file's feed. The form asks first, naming the feeds.</Explain>}
    </FormSection>
    </div>
  );
}

/**
 * Core names a problem with a part of a `files` entry by that part (`files[0].feed.format`,
 * config/validate.rs). The form shows an entry as one field, so the problem is shown at the
 * entry, saying which part it is about.
 */
export function providerIssueAt(issue: Issue): Issue {
  const m = /^(files\[\d+\])\.(.+)$/.exec(issue.field ?? "");
  const field = m?.[1];
  const rest = m?.[2];
  if (!field || !rest) return issue;
  const part = rest === "feed" ? "the feed settings" : `the feed settings (${rest.replace(/^feed\./, "")})`;
  return { ...issue, field, message: `${part}: ${issue.message}` };
}

/** An entry's problem that is about its feed's format (`providerIssueAt`): the text after the part. */
const FORMAT_PROBLEM = /^the feed settings \(format\): (.+)$/s;

/** The form's own checks: what core would refuse anyway, said by the field. */
export function validateProvider(v: FeedProviderDef, module?: ModuleInfo): Record<string, string> {
  const out: Record<string, string> = {};
  if (!v.module) out.module = "Choose the download module.";
  (v.files ?? []).forEach((f, i) => {
    const refused = formatRefusal(module, (f.feed as { format?: unknown } | null | undefined)?.format);
    if (!f.match.trim()) out[`files[${i}]`] = "Type a pattern or a path, or remove the entry.";
    else if (refused) out[`files[${i}]`] = `the feed settings (format): ${refused}`;
  });
  if ((v.exclude ?? []).length > EXCLUDE_CAP) out.exclude = `At most ${EXCLUDE_CAP} excluded files.`;
  return out;
}
