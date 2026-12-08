// A lookup provider's settings (DESIGN §6.8; terminology record §3): how it is reached (the
// module's own form), what happens when it cannot answer, which names it is asked about, and
// its limits, each worded with where the limit applies.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { SchemaForm, blockOverride, type FieldOverride, type FieldRenderProps } from "@/components/schema-form/schema-form";
import { AttentionCallout } from "@/components/patterns/attention";
import { FormSection } from "@/components/patterns/form";
import { ProvenanceAside, SettingField, liveClass, liveState } from "@/components/patterns/setting-field";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { useEntities, useSettings } from "@/api/queries";
import type { BundleDef, LookupProviderDef } from "@/api/types";
import { nextRuns, parseCron } from "@/lib/cron";
import { formatTime, humanize } from "@/lib/format";
import { classify, deref, type SchemaObject, type SchemaRoot } from "@/lib/schema";
import { BUNDLE_PURPOSE, CATEGORY, LOOKUP_FAIL_MODE, label, options, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import type { ListsFormApi } from "@/features/lists/entity-form";
import { NameIdFields } from "@/features/lists/id-field";
import { isPlain, keysOf, under } from "@/features/lists/inherit";
import { MAX_ASKED_MEMBERS, encryptedGroupProblem, groupTransport, lookupGroupProblem } from "@/features/network/references";
import { ProxyPicker } from "@/features/proxies/proxy-picker";
import { WithSecretFields } from "@/features/secrets/secret-fields";
import { GroupPicker } from "@/features/upstreams/group-picker";
import { TrustStorePicker } from "@/features/trust-stores/trust-store-picker";
import { Field } from "@/components/patterns/field";
import { Setting, SettingsSection, type SettingSpec } from "@/features/lists/settings";
import { MAX_TTL_S, plainDnsWarning, type LookupModule } from "./data";

export type LookupForm = ListsFormApi<"lookup-providers">;

const WHERE = "Per provider, on each running edge and on core separately.";

export const LOOKUP_LABELS: Record<string, string> = {
  name: "Name",
  id: "Id",
  module: "Module",
  category: "Category",
  config: "Connection",
  trust_store: "Trust store",
  proxy: "Proxy",
  dns_group: "Names resolve through",
  fail_mode: "When it cannot answer in time",
  before_answer_timeout_ms: "Time to wait before answering",
  after_answer_timeout_ms: "Time to wait after answering",
  retries: "Retry on core",
  after_answer_max_attempts: "Attempts on core",
  "scope.qtypes": "Query types asked about",
  "scope.include_bundles": "Ask only about names in",
  "scope.exclude_bundles": "Never ask about names in",
  "limits.rps": "Requests per second",
  "limits.burst": "Burst",
  "limits.max_inflight": "Requests in flight",
  "breaker.failures": "Failures that open the breaker",
  "breaker.open_s": "Time the breaker stays open",
  "breaker.half_open": "Trial requests when it half-opens",
  "cache.block_ttl_s": "Keep a Block verdict for",
  "cache.clean_ttl_s": "Keep a Clean verdict for",
  "cache.unknown_ttl_s": "Keep an Unknown verdict for",
  "cache.error_ttl_s": "Remember an error for",
  "cache.max_mib": "Verdict memory on an edge",
  "recheck.enabled": "Recheck names later",
  "recheck.after": "Recheck after",
  "recheck.jitter": "Spread rechecks over",
  "recheck.max_per_day": "Rechecks per day",
};

const spec = (path: string, help: React.ReactNode, control: SettingSpec["control"]): SettingSpec => ({ path, label: LOOKUP_LABELS[path] ?? path, help, control });

const BASICS: SettingSpec[] = [spec("category", "What the provider's verdicts are about. A profile's traffic alerts choose lookup providers by this.", { kind: "select", options: options(CATEGORY) })];

function failure(v: LookupProviderDef): SettingSpec[] {
  return [
    spec("fail_mode", <>For a profile that asks this provider before answering. {term(LOOKUP_FAIL_MODE, v.fail_mode ?? "open").help} After answering, a failure only means no verdict.</>, { kind: "select", options: options(LOOKUP_FAIL_MODE) }),
    spec("before_answer_timeout_ms", "How long an edge waits for this provider's verdict before it answers the query. A profile's own time budget for all its lookups can end the wait sooner.", { kind: "number", unit: "ms" }),
    spec("after_answer_timeout_ms", "How long core waits for a verdict when it asks after the query was answered, and on a recheck.", { kind: "number", unit: "ms" }),
    spec("retries", "Whether core asks again later about a name whose lookup failed or timed out on an edge.", { kind: "switch", on: "Core retries failed lookups", off: "A failed lookup is not retried" }),
    spec("after_answer_max_attempts", "How many times core asks about one name before it gives up.", { kind: "number", unit: "attempts" }),
  ];
}

const LIMITS: SettingSpec[] = [
  spec("limits.rps", `The steady rate of requests to the provider. ${WHERE} Three edges and core, for example, can together send four times this.`, { kind: "number", unit: "requests per second" }),
  spec("limits.burst", `How many requests may go out at once above the steady rate. ${WHERE}`, { kind: "number", unit: "requests" }),
  spec("limits.max_inflight", `How many requests may wait for the provider's answer at the same time. ${WHERE}`, { kind: "number", unit: "requests" }),
];

const BREAKER: SettingSpec[] = [
  spec("breaker.failures", `After this many failures in a row the provider is not asked for a while (the breaker opens). ${WHERE}`, { kind: "number", unit: "failures" }),
  spec("breaker.open_s", "How long the provider is not asked once the breaker has opened.", { kind: "number", unit: "seconds" }),
  spec("breaker.half_open", "How many requests are let through to find out whether the provider works again.", { kind: "number", unit: "requests" }),
];

const CACHE: SettingSpec[] = [
  spec("cache.block_ttl_s", "How long a verdict that a name is bad is used without asking again. At most 30 days.", { kind: "number", unit: "seconds" }),
  spec("cache.clean_ttl_s", "How long a verdict that a name is fine is used without asking again. At most 30 days.", { kind: "number", unit: "seconds" }),
  spec("cache.unknown_ttl_s", "How long “the provider does not know this name” is used without asking again. At most 30 days.", { kind: "number", unit: "seconds" }),
  spec("cache.error_ttl_s", "How long a failed lookup is remembered, so a broken provider is not asked about the same name at once. At most 30 days.", { kind: "number", unit: "seconds" }),
  spec("cache.max_mib", "How much memory each edge may use for this provider's verdicts. Edges only; core keeps its verdicts on disk.", { kind: "number", unit: "MiB" }),
];

const RECHECK: SettingSpec[] = [
  spec("recheck.enabled", "Core asks again, later, about names that were answered: a name that turns bad after it was allowed raises a “found later” alert. Core only; edges never recheck.", { kind: "switch", on: "Core rechecks names", off: "No rechecks" }),
  spec("recheck.after", "How long after a name was first seen each recheck happens, for example 1d and 2d.", { kind: "tags", placeholder: "1d" }),
  spec("recheck.jitter", "Rechecks are spread over this long so they do not all go out together.", { kind: "duration" }),
  spec("recheck.max_per_day", "The most rechecks core sends to this provider in a day. Core rechecks only: lookups for live queries are not counted or capped by this.", { kind: "number", unit: "rechecks", none: "no daily cap" }),
];

/** The form's own checks: core refuses a verdict lifetime over 30 days. */
export function validateLookup(v: LookupProviderDef): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of ["block_ttl_s", "clean_ttl_s", "unknown_ttl_s", "error_ttl_s"] as const) {
    const t = v.cache?.[k];
    if (typeof t === "number" && t > MAX_TTL_S) out[`cache.${k}`] = `At most 30 days (${MAX_TTL_S.toLocaleString("en-US")} seconds).`;
  }
  // A `dns` provider names a shared upstream group, and only that (#11, #12: `servers_group_only`).
  const servers = isPlain(v.config) ? v.config.servers : undefined;
  if (v.module === "dns" && !(isGroupRef(servers) && servers.group.trim() !== "")) out.config = "Choose the upstream group the provider asks.";
  return out;
}

/** `{"group": "<id>"}`: servers from a shared upstream group (#11). */
export function isGroupRef(v: unknown): v is { group: string } {
  return isPlain(v) && typeof v.group === "string" && Object.keys(v).length === 1;
}

/**
 * The module setting that can name a shared upstream group instead of listing servers (the `dns`
 * module's `servers`: a list, or a `GroupRef` whose `group` is `x-picket-ref: upstream_group`).
 */
export function groupSetting(schema: SchemaRoot): string | null {
  for (const [key, prop] of Object.entries((schema as SchemaObject).properties ?? {})) {
    const c = classify(prop, schema);
    if (c.kind !== "union") continue;
    if ((c.variants ?? []).some((v) => deref(v.properties?.group, schema)["x-picket-ref"] === "upstream_group") && (c.variants ?? []).some((v) => v.type === "array")) return key;
  }
  return null;
}

/** A value a word says: a string, a number or a switch. */
const isScalar = (x: unknown): x is string | number | boolean => typeof x === "string" || typeof x === "number" || typeof x === "boolean";

const counted = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** A list in words: servers by their addresses, anything else by how many entries it has. */
function listWords(v: unknown[]): string {
  if (v.length === 0) return "none";
  const ips = v.map((x) => (isPlain(x) && typeof x.ip === "string" ? x.ip : null));
  return ips.every((x) => x !== null) ? `${counted(v.length, "server", "servers")} (${ips.join(", ")})` : counted(v.length, "entry", "entries");
}

/** A module setting's value in words, for what Reset brings back. */
export function configWords(v: unknown): string {
  if (typeof v === "string") return v || "empty";
  if (isScalar(v)) return String(v);
  if (v === null || v === undefined) return "not set";
  if (isGroupRef(v)) return `the upstream group ${v.group}`;
  if (Array.isArray(v)) return listWords(v);
  return Object.entries(v as Record<string, unknown>)
    .filter(([, x]) => isScalar(x))
    .map(([k, x]) => `${humanize(k).toLowerCase()} ${String(x)}`)
    .join(", ");
}

/** Whether a module setting is shown as a group of controls (labelled by a span, not for one control), as the schema form decides. */
function isBlock(prop: unknown, root: SchemaRoot): boolean {
  const c = classify(prop as SchemaObject, root);
  if (c.kind === "array") return !["string", "number", "integer"].includes(classify(c.schema.items, root).kind);
  return ["object", "map", "union", "any"].includes(c.kind);
}

/**
 * Where a provider's questions go (#11, #12; decision record 0220): a shared upstream group, and
 * only that. The provider asks the group's members in the group's order, each over its own
 * protocol, so it has no transport of its own. "New upstream group" makes one in place, from the
 * preset of the same service as the provider's (`suggest`) or of the admin's own upstreams.
 */
function ServersField({ p, module, suggest }: { p: FieldRenderProps; module?: LookupModule; suggest?: string | null }) {
  const { value, onChange, id } = p;
  const group = isGroupRef(value) ? value.group : null;
  return (
    <GroupPicker
      label="Upstream group"
      help={`The resolvers the provider sends its verdict queries to, in the group's order, each over its own protocol. At most ${MAX_ASKED_MEMBERS} upstreams, all encrypted or all plain; a plain group only reaches resolvers on your own network.`}
      purpose={`The provider sends its verdict queries to the group's upstreams, in the group's order, each over its own protocol. Groups of at most ${MAX_ASKED_MEMBERS} upstreams of one kind are offered.`}
      field={{ id: `${id}-group`, error: null }}
      value={group || null}
      onChange={(g) => onChange({ group: g ?? "" })}
      problem={lookupGroupProblem}
      suggest={suggest}
    >
      {(g, upstreams) => (
        <>
          <GroupRoute group={g.id ?? ""} lead="Its verdict queries go to the group's upstreams" />
          {groupTransport(g.upstreams ?? [], upstreams) === "plain" ? <AttentionCallout item={{ tone: "attention", title: "This group is plain DNS", effect: plainDnsWarning(module) }} /> : null}
        </>
      )}
    </GroupPicker>
  );
}

/**
 * A module setting with where its value comes from (#12): From preset …, Default, or Set here with
 * a Reset that says what it brings back. Set here, the setting is marked with an accent bar; an
 * inherited one reads muted, and any edit makes it an override.
 */
function ConfigSetting({ api, path, name, children }: { api: LookupForm; path: string; name: string; children: React.ReactNode }) {
  const prov = api.prov(path, configWords);
  if (!prov) return <>{children}</>;
  const inside = (api.inheritance?.overrides ?? []).filter((p) => under(p, path) && p !== path).map((p) => humanize(keysOf(p.slice(path.length + 1)).join(" ")).toLowerCase());
  const state = liveState(true, prov);
  return (
    <div className={cn("space-y-1", liveClass(state))} data-live={state} data-path={path}>
      {children}
      <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-caption text-muted-foreground" data-slot="origin" data-path={path}>
        <ProvenanceAside label={name} provenance={prov} onReset={() => api.reset(path)} live />
        {prov.source === "override" && inside.length > 0 && <span>({inside.join(", ")})</span>}
        {prov.source === "override" && prov.inherited === undefined && <span>Without it, the module&apos;s own default applies.</span>}
        {prov.source === "override" && prov.inherited !== undefined && prov.inherited.length > 40 && <span>{`${prov.inheritedFrom ?? "The module's default"} would be ${prov.inherited}.`}</span>}
      </p>
    </div>
  );
}

/**
 * The module's own settings, from its schema: where the provider is, and how to ask it. A setting
 * that names a shared upstream group (#11, the `dns` module's `servers`) is a group picker, and
 * `transport`, which follows the group's members, is not shown. `origin` says under each other
 * setting where its value comes from (#12).
 */
export function ConnectionForm({ module, value, onChange, origin, suggest }: { module?: LookupModule; value: unknown; onChange: (v: unknown) => void; origin?: (key: string, name: string, control: React.ReactNode) => React.ReactNode; /** The group preset a new group made for the servers starts on. */ suggest?: string | null }) {
  const schema = module?.config_schema as SchemaRoot | undefined;
  const servers = React.useMemo(() => (schema ? groupSetting(schema) : null), [schema]);
  const overrides = React.useMemo<Record<string, FieldOverride>>(() => {
    const out: Record<string, FieldOverride> = {
      "self_test.cron": ({ renderDefault, value: cron }) => {
        const text = typeof cron === "string" ? cron : "";
        const runs = text ? nextRuns(text, 3) : null;
        return (
          <div className="space-y-1">
            {renderDefault()}
            {text && !parseCron(text) ? (
              <p className="text-small text-critical-foreground">Not a schedule this form can read: five fields, minute hour day month weekday, in UTC.</p>
            ) : runs && runs.length ? (
              <p className="text-small text-muted-foreground">Next: {runs.map((d) => formatTime(d.getTime())).join(", ")}.</p>
            ) : null}
          </div>
        );
      },
    };
    if (!schema) return out;
    for (const [key, prop] of Object.entries((schema as SchemaObject).properties ?? {})) {
      const name = humanize(key);
      if (key === servers) {
        // The list's own control comes back here once more, with the list's schema: that one is drawn as it is.
        out[key] = blockOverride((p) => (p.c.kind === "union" ? <ServersField p={p} module={module} suggest={suggest} /> : p.renderDefault()));
        continue;
      }
      if (!origin) continue;
      const inner = out[key];
      const render = (p: FieldRenderProps) => origin(key, p.label || name, inner ? inner(p) : p.renderDefault());
      out[key] = isBlock(prop, schema) ? blockOverride(render) : render;
    }
    return out;
  }, [schema, servers, module, origin, suggest]);
  if (module && schema) {
    // The transport follows the group's members (`transport_from_group`): no control for it.
    const hidden = servers ? ["transport"] : [];
    return (
      <WithSecretFields>
        <SchemaForm schema={schema} root={schema} value={value} onChange={onChange} overrides={overrides} hidden={hidden} idPrefix={`lcfg-${module.id}`} />
      </WithSecretFields>
    );
  }
  return <SchemaForm schema={{ description: "The module's settings as JSON." }} value={value} onChange={onChange} idPrefix="lcfg-json" />;
}

/** Why core refuses a bundle in a lookup scope (config/validate.rs `scope_bundles`), or null. */
export function scopeRefusal(b: BundleDef): string | null {
  if (b.purpose === "reference") return "a safety-check bundle cannot limit a lookup";
  const cold = (b.purpose ?? "block") === "block" && (b.feeds ?? []).some((f) => f.tier === "cold" || (f.tier === "auto" && b.hot_max_mib !== null && b.hot_max_mib !== undefined));
  return cold ? "can have a part on disk, which a lookup scope cannot use" : null;
}

/** Choosing bundles for the provider's scope: lookup-scope bundles first, since that is what they are for. */
function BundlePicker({ api, path, help }: { api: LookupForm; path: "scope.include_bundles" | "scope.exclude_bundles"; help: React.ReactNode }) {
  const bundles = useEntities("bundles");
  const value = (api.get(path) as string[] | undefined) ?? [];
  const f = api.field(path);
  const known = [...(bundles.data ?? [])].sort((a, b) => Number(b.purpose === "lookup_scope") - Number(a.purpose === "lookup_scope") || (a.id ?? "").localeCompare(b.id ?? ""));
  const gone = value.filter((id) => bundles.data && !known.some((b) => b.id === id));
  return (
    <SettingField label={LOOKUP_LABELS[path] ?? path} help={help} id={f.id} error={f.error} provenance={api.prov(path, (def) => (def as string[]).join(", ") || "none")} onReset={() => api.reset(path)} live={!!api.inheritance} effective={value.length === 0 ? "No bundle chosen." : undefined}>
      {(control) => (
        <div {...control} role="group" aria-labelledby={`${control.id}-label`} className="flex flex-wrap gap-x-4 gap-y-1.5 rounded-md border p-2">
          {bundles.data === undefined && <span className="text-small text-muted-foreground">{bundles.error ? "The bundles could not be read." : "Reading the bundles…"}</span>}
          {known.map((b) => {
            // A bundle core would refuse is not offered; one already chosen can be taken out.
            const refused = scopeRefusal(b);
            const chosen = value.includes(b.id ?? "");
            return (
              <label key={b.id} className="flex items-center gap-1.5 text-body">
                <Checkbox checked={chosen} disabled={refused !== null && !chosen} onCheckedChange={(on) => api.set(path, on === true ? [...value, b.id ?? ""] : value.filter((x) => x !== b.id))} />
                <span className="font-mono text-small">{escapeControl(b.id ?? "")}</span>
                <span className={refused && chosen ? "text-caption text-critical-foreground" : "text-caption text-muted-foreground"}>{refused ? `${label(BUNDLE_PURPOSE, b.purpose ?? "block")}: ${refused}` : label(BUNDLE_PURPOSE, b.purpose ?? "block")}</span>
              </label>
            );
          })}
          {gone.map((id) => (
            <label key={id} className="flex items-center gap-1.5 text-body">
              <Checkbox checked onCheckedChange={() => api.set(path, value.filter((x) => x !== id))} />
              <span className="font-mono text-small">{escapeControl(id)}</span>
              <span className="text-caption text-critical-foreground">(not found)</span>
            </label>
          ))}
        </div>
      )}
    </SettingField>
  );
}

/** Name, id (while creating), category. */
export function LookupBasics({ api }: { api: LookupForm }) {
  return (
    <FormSection title="Basics" tally={api.tallyIn(BASICS.map((s) => s.path))}>
      {api.creating ? (
        <NameIdFields api={api} nameHelp="What people call the provider. Profiles refer to it by its id." namePlaceholder="Quad9 threat check" />
      ) : (
        <Setting api={api} spec={{ path: "name", label: "Name", own: true, help: "What people call the provider. Its id never changes.", control: { kind: "text" } }} />
      )}
      {BASICS.map((s) => (
        <Setting key={s.path} api={api} spec={s} />
      ))}
    </FormSection>
  );
}

/** How the provider is reached: the module's own form, each setting with where its value comes from. */
export function LookupConnection({ api, module }: { api: LookupForm; module?: LookupModule }) {
  const live = !!api.inheritance;
  const origin = React.useCallback(
    (key: string, name: string, control: React.ReactNode) => (
      <ConfigSetting api={api} path={`config.${key}`} name={name}>
        {control}
      </ConfigSetting>
    ),
    [api],
  );
  const schema = module?.config_schema as SchemaRoot | undefined;
  const servers = schema ? groupSetting(schema) : null;
  // A `dns` provider from a service's preset makes its group from the same service's group preset.
  const preset = isPlain(api.v.preset) && typeof api.v.preset.id === "string" ? api.v.preset.id : null;
  const keys = Object.keys(schema?.properties ?? {}).filter((k) => k !== servers && k !== "transport");
  return (
    <FormSection
      title="Connection"
      tally={api.tallyIn(keys.map((k) => `config.${k}`))}
      description={
        servers ? (
          <>
            Where the <span className="font-mono">{escapeControl(api.v.module ?? "")}</span> module sends its questions (an upstream group), how it reads the answers, and the name it tests itself with.
          </>
        ) : (
          <>
            How the <span className="font-mono">{escapeControl(api.v.module ?? "")}</span> module reaches the service and reads its answers, and the name it tests itself with. A credential, such as an API key in a header, is chosen from the stored secrets.
          </>
        )
      }
      errors={api.errorsIn(["config", "trust_store"])}
    >
      <ConnectionForm module={module} value={api.v.config ?? {}} onChange={(c) => api.set("config", c)} origin={live ? origin : undefined} suggest={preset === "quad9" || preset === "nextdns" ? preset : null} />
      {api.field("config").error && (
        <p role="alert" className="text-small text-critical-foreground">
          {api.field("config").error}
        </p>
      )}
      {/* An HTTP module's requests; a dns provider's servers carry their own trust (their upstreams'). */}
      {(api.v.module ?? "") !== "" && api.v.module !== "dns" && (
        <Field
          {...api.field("trust_store")}
          label="Trust store"
          help="The certificate authorities its HTTPS requests trust, on core and on every edge: beside the public ones, or in their place, as the trust store says. Set here for this provider only: a preset never chooses it."
        >
          {(control) => (
            <TrustStorePicker
              {...control}
              value={api.v.trust_store}
              onChange={(id) => api.set("trust_store", id)}
              purpose="The certificate authorities this provider's HTTPS requests trust: beside the public ones, or in their place, as the trust store says."
            />
          )}
        </Field>
      )}
      {(api.v.module ?? "") !== "" && api.v.module !== "dns" && <LookupRoutes api={api} live={live} />}
    </FormSection>
  );
}

/**
 * An HTTP provider's two routes (#66), each with where its value comes from: its own proxy for
 * its requests (the proxy resolves the destination's name), and, when direct, the upstream group
 * its names resolve through (inherited: core's resolver on core, the default profile's group on
 * an edge), and so that group's route. The two are independent.
 */
function LookupRoutes({ api, live }: Readonly<{ api: LookupForm; live: boolean }>) {
  const proxy = typeof api.v.proxy === "string" ? api.v.proxy : null;
  const group = typeof api.v.dns_group === "string" ? api.v.dns_group : null;
  return (
    <>
      <SettingField
        label={LOOKUP_LABELS.proxy ?? "Proxy"}
        help="Its HTTPS requests, on core and on every edge that runs it, go through this proxy, which resolves the service's name itself. Direct: they connect from where the lookup runs."
        provenance={api.prov("proxy", (x) => (typeof x === "string" ? x : "Direct"))}
        onReset={() => api.reset("proxy")}
        live={live}
        {...api.field("proxy")}
      >
        {(control) => (
          <ProxyPicker
            {...control}
            value={proxy}
            onChange={(p) => api.set("proxy", p)}
            purpose="Use a saved proxy for this provider's requests on core and on edges, or connect directly. Its DNS group's route doesn't change this."
          />
        )}
      </SettingField>
      {proxy !== null && <p className="text-small text-muted-foreground" data-slot="effective-route">Its names: resolved by proxy {proxy}, never by a DNS group.</p>}
      {proxy === null && (
        <GroupPicker
          label={LOOKUP_LABELS.dns_group ?? "Names resolve through"}
          help={
            group === null
              ? "Inherited: core's resolver on core, the default profile's group on an edge. Choose a group to resolve the provider's names through it everywhere, and through its route."
              : "Its names resolve through this group, on core and on edges, and through the group's route. Clear it to inherit again."
          }
          purpose="The provider's host names resolve through this group's upstreams, on core and on every edge that runs it, through the group's route. Groups of encrypted upstreams are offered."
          field={api.field("dns_group")}
          value={group}
          onChange={(id) => (id === null ? api.reset("dns_group") : api.set("dns_group", id))}
          problem={encryptedGroupProblem}
          noneLabel="Inherited (core's resolver, the default profile's group on an edge)"
        >
          {(g) => (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <GroupRoute group={g.id ?? ""} lead="Its names resolve through the group's upstreams" />
              <Button type="button" variant="outline" size="sm" onClick={() => api.reset("dns_group")}>
                Inherit again
              </Button>
            </div>
          )}
        </GroupPicker>
      )}
      {proxy === null && group === null && <InheritedRoutes />}
    </>
  );
}

/** A group's effective route in words: its proxy, or direct (#66). */
function routeWords(groupId: string | null, groups: { id?: string; proxy?: string | null }[] | undefined, proxies: { id: string; name: string }[] | undefined): string {
  if (groupId === null) return "directly, by the host's resolver";
  const g = groups?.find((x) => x.id === groupId);
  if (!g) return groups ? `through group ${groupId}, which doesn't exist` : "…";
  const p = typeof g.proxy === "string" ? g.proxy : null;
  if (p === null) return "directly";
  const named = proxies?.find((x) => x.id === p);
  const proxy = named ? named.name + " (" + p + ")" : p;
  return `through proxy ${proxy}`;
}

/** The chosen group's effective route (#66): what its connections go through. */
function GroupRoute({ group, lead }: Readonly<{ group: string; lead: string }>) {
  const groups = useEntities("upstream-groups");
  const proxies = useEntities("proxies");
  return (
    <p className="text-small text-muted-foreground" data-slot="effective-route">
      {lead} {routeWords(group, groups.data, proxies.data)}.
    </p>
  );
}

/**
 * Where an inheriting provider's names resolve, with each group's route (#66): core's resolver
 * on core, the default profile's group on an edge.
 */
function InheritedRoutes() {
  const settings = useSettings();
  const profiles = useEntities("profiles");
  const groups = useEntities("upstream-groups");
  const proxies = useEntities("proxies");
  const s = settings.data?.settings;
  if (!s) return null;
  const resolver = !s.resolver || s.resolver === "system" ? null : s.resolver.group;
  const defaultProfile = profiles.data?.find((p) => p.id === s.default_profile);
  const edgeGroup = defaultProfile?.upstream_group ?? null;
  return (
    <p className="text-small text-muted-foreground" data-slot="effective-route">
      On core its names resolve {resolver === null ? "through the host's resolver, directly" : `through core's resolver group ${resolver}, ${routeWords(resolver, groups.data, proxies.data)}`}. On an edge they resolve{" "}
      {edgeGroup === null ? "through the edge's default group" : `through the default profile's group ${edgeGroup}, ${routeWords(edgeGroup, groups.data, proxies.data)}`}.
    </p>
  );
}

/** What happens when it cannot answer, which names it is asked about, and the advanced limits. */
export function LookupBehaviour({ api }: { api: LookupForm }) {
  const scope = "A profile that attaches this provider can narrow this further but never widen it: an exclusion here or on the profile wins.";
  return (
    <>
      <SettingsSection api={api} title="When it cannot answer" specs={failure(api.v)} />
      <FormSection title="Which names it is asked about" description={scope} tally={api.tallyIn(["scope.qtypes", "scope.include_bundles", "scope.exclude_bundles"])} errors={api.errorsIn(["scope"])}>
        <Setting api={api} spec={spec("scope.qtypes", "Only queries of these types are sent to the provider. A Block verdict for a name then blocks every one of these types.", { kind: "tags", placeholder: "A", suggestions: ["A", "AAAA", "HTTPS", "CNAME", "SVCB", "MX", "TXT"] })} />
        <BundlePicker api={api} path="scope.include_bundles" help="When any bundle is chosen, only names that match one of them are sent to the provider. With none chosen, every name is, except the excluded ones." />
        <BundlePicker api={api} path="scope.exclude_bundles" help="Names that match one of these bundles are never sent to the provider: names that must not leave the network, and names already allowed." />
        <p className="text-small text-muted-foreground">
          A bundle for this is one whose purpose is {label(BUNDLE_PURPOSE, "lookup_scope")}.{" "}
          <Link to="/new/bundle" search={{ purpose: "lookup_scope" }} className="underline underline-offset-2">
            Create a lookup-scope bundle
          </Link>
        </p>
      </FormSection>
      <SettingsSection api={api} title="Limits" description={`How hard the provider may be asked. ${WHERE}`} advanced specs={LIMITS} />
      <SettingsSection api={api} title="Circuit breaker" description="Stops asking a provider that keeps failing, and tries again after a pause." advanced specs={BREAKER} />
      <SettingsSection api={api} title="Verdict lifetimes and memory" description="How long each kind of verdict is reused before the provider is asked again." advanced specs={CACHE} />
      <SettingsSection api={api} title="Rechecks" description="Core's later checks of names that were already answered. Core only." advanced specs={RECHECK} />
    </>
  );
}
