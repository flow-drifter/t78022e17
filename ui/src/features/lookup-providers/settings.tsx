// A lookup provider's settings (DESIGN §6.8; terminology record §3): how it is reached (the
// module's own form), what happens when it cannot answer, which names it is asked about, and
// its limits, each worded with where the limit applies.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { SchemaForm, type FieldOverride } from "@/components/schema-form/schema-form";
import { FormSection } from "@/components/patterns/form";
import { SettingField } from "@/components/patterns/setting-field";
import { Checkbox } from "@/components/ui/checkbox";
import { useEntities } from "@/api/queries";
import type { BundleDef, LookupProviderDef } from "@/api/types";
import { nextRuns, parseCron } from "@/lib/cron";
import { formatTime } from "@/lib/format";
import type { SchemaRoot } from "@/lib/schema";
import { BUNDLE_PURPOSE, CATEGORY, LOOKUP_FAIL_MODE, label, options, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import type { ListsFormApi } from "@/features/lists/entity-form";
import { NameIdFields } from "@/features/lists/id-field";
import { WithSecretPicker } from "@/features/secrets/secret-picker";
import { Setting, SettingsSection, type SettingSpec } from "@/features/lists/settings";
import { MAX_TTL_S, type LookupModule } from "./data";

export type LookupForm = ListsFormApi<"lookup-providers">;

const WHERE = "Per provider, on each running edge and on core separately.";

export const LOOKUP_LABELS: Record<string, string> = {
  name: "Name",
  id: "Id",
  module: "Module",
  category: "Category",
  config: "Connection",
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
  return out;
}

/** The module's own settings, from its schema: where the provider is, and how to ask it. */
export function ConnectionForm({ module, value, onChange }: { module?: LookupModule; value: unknown; onChange: (v: unknown) => void }) {
  const overrides = React.useMemo<Record<string, FieldOverride>>(
    () => ({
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
    }),
    [],
  );
  if (module) {
    const schema = module.config_schema as SchemaRoot;
    return (
      <WithSecretPicker>
        <SchemaForm schema={schema} root={schema} value={value} onChange={onChange} overrides={overrides} idPrefix={`lcfg-${module.id}`} />
      </WithSecretPicker>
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
    <SettingField label={LOOKUP_LABELS[path] ?? path} help={help} id={f.id} error={f.error} provenance={api.prov(path, (def) => (def as string[]).join(", ") || "none")} onReset={() => api.reset(path)} effective={value.length === 0 ? "No bundle chosen." : undefined}>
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
    <FormSection title="Basics">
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

/** How the provider is reached: the module's own form. */
export function LookupConnection({ api, module }: { api: LookupForm; module?: LookupModule }) {
  return (
    <FormSection
      title="Connection"
      description={
        <>
          How the <span className="font-mono">{escapeControl(api.v.module ?? "")}</span> module reaches the service and reads its answers, and the name it tests itself with. A value written as{" "}
          <span className="font-mono">{"${secret:name}"}</span> is taken from a stored secret.
        </>
      }
      errors={api.errorsIn(["config"])}
    >
      <ConnectionForm module={module} value={api.v.config ?? {}} onChange={(c) => api.set("config", c)} />
      {api.field("config").error && (
        <p role="alert" className="text-small text-critical-foreground">
          {api.field("config").error}
        </p>
      )}
    </FormSection>
  );
}

/** What happens when it cannot answer, which names it is asked about, and the advanced limits. */
export function LookupBehaviour({ api }: { api: LookupForm }) {
  const scope = "A profile that attaches this provider can narrow this further but never widen it: an exclusion here or on the profile wins.";
  return (
    <>
      <SettingsSection api={api} title="When it cannot answer" specs={failure(api.v)} />
      <FormSection title="Which names it is asked about" description={scope} errors={api.errorsIn(["scope"])}>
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
