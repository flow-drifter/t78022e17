// Which of a file's rules a feed keeps (feeds.md §2, §8): per rule type, whether its entries are
// replaced by each update, kept adding to, or not stored; and the three kinds of rule beyond a
// plain block that a feed keeps or drops. A control for something that cannot apply is absent
// (DESIGN §6.8).
import { FormSection } from "@/components/patterns/form";
import { IdSelect } from "@/components/patterns/select";
import { DurationInput } from "@/components/patterns/inputs";
import { SettingField } from "@/components/patterns/setting-field";
import type { FeedDef } from "@/api/types";
import { formatSeconds, parseDuration } from "@/lib/format";
import { FEED_MODE, POLICY_OPTION, RULE_TYPE, label, term } from "@/lib/terms";
import type { ListsFormApi } from "@/features/lists/entity-form";
import { POLICY_OPTIONS, RULE_TYPES, policyDefault, type PolicyOptionName } from "./data";

export type FeedForm = ListsFormApi<"feeds">;

/** The three kinds of rule beyond a plain block, as the pages call them. */
export const POLICY_OPTION_NAME: Record<string, string> = {
  redirects: "Redirects",
  client_rules: "Rules for single devices",
  browser_changes: "Browser changes",
};

const POLICY_HELP: Record<PolicyOptionName, string> = {
  redirects: "Hosts lines that map a name to another address, and rules that return records of their own. Kept, the feed can answer a name with an address it chooses.",
  client_rules: "Rules limited to one device or one device tag. Kept, the feed can treat one device differently from the others.",
  browser_changes: "Browser rules that do more than block a request or hide an element: scripts and injected code. They reach the browser lists built from this feed.",
};

const MODE_OPTIONS = ["replace", "aggregate", "drop"].map((value) => ({ value, label: label(FEED_MODE, value) }));

/** One of the three keep-or-drop choices: set here, or the default (which differs for a manual list), with core's source and Reset (#70). */
function PolicySetting({ api, option, manual }: Readonly<{ api: FeedForm; option: PolicyOptionName; manual: boolean }>) {
  const path = `rule_policy.${option}`;
  const value = (api.get(path) as string | null | undefined) ?? policyDefault(option, manual);
  const f = api.field(path);
  return (
    <SettingField
      label={POLICY_OPTION_NAME[option] ?? option}
      help={POLICY_HELP[option]}
      id={f.id}
      error={f.error}
      provenance={api.prov(path, (v) => label(POLICY_OPTION, typeof v === "string" ? v : policyDefault(option, manual)))}
      onReset={() => api.reset(path)}
      live={!!api.inheritance}
    >
      {(control) => <IdSelect {...control} value={value} onChange={(v) => (v === null ? api.reset(path) : api.set(path, v))} options={["keep", "drop"].map((v) => ({ value: v, label: label(POLICY_OPTION, v) }))} className="w-full sm:w-80" />}
    </SettingField>
  );
}

/** A rule type's handling in words: its mode, and an aggregate's expiry. */
function modeWords(v: unknown): string {
  const spec = (v ?? {}) as { mode?: string; expire_after?: string | null };
  const mode = label(FEED_MODE, spec.mode ?? "replace");
  return spec.mode === "aggregate" && spec.expire_after ? `${mode}, removed after ${formatSeconds(parseDuration(spec.expire_after))}` : mode;
}

/**
 * How one rule type's entries are kept, and for one that keeps adding, how long an entry stays:
 * one setting (#70: `modes.<type>` is set here or inherited as a whole, the mode with its
 * expiry), with one source and one Reset. Leaving `aggregate` drops the expiry, which applies to
 * it alone.
 */
function ModeSetting({ api, type }: Readonly<{ api: FeedForm; type: (typeof RULE_TYPES)[number] }>) {
  const path = `modes.${type}`;
  const spec = (api.get(path) ?? {}) as { mode?: string; expire_after?: string | null };
  const mode = spec.mode ?? (type === "browser" ? "drop" : "replace");
  const expiry = spec.expire_after ?? null;
  const f = api.field(path);
  const set = (next: { mode: string; expire_after?: string | null }) => api.set(path, next.mode === "aggregate" && next.expire_after ? { mode: next.mode, expire_after: next.expire_after } : { mode: next.mode });
  return (
    <SettingField
      label={`${label(RULE_TYPE, type)} rules`}
      help={
        <>
          {term(RULE_TYPE, type).help} {term(FEED_MODE, mode).help}
        </>
      }
      id={f.id}
      error={f.error}
      provenance={api.prov(path, modeWords)}
      onReset={() => api.reset(path)}
      live={!!api.inheritance}
    >
      {(control) => (
        <div className="space-y-2">
          <IdSelect {...control} value={mode} onChange={(m) => set({ mode: m ?? mode, expire_after: expiry })} options={MODE_OPTIONS} className="w-full sm:w-80" />
          {mode === "aggregate" && (
            <label className="flex flex-wrap items-center gap-2 text-body">
              <span>{`${label(RULE_TYPE, type)} entries are removed after`}</span>
              <DurationInput value={expiry} units={["h", "d"]} onChange={(d) => set({ mode, expire_after: d || null })} unitLabel={`${label(RULE_TYPE, type)} entries are removed after: unit`} />
              <span className="w-full text-small text-muted-foreground">How long an entry stays after the first accepted update that no longer has it. Empty: it stays until a full replacement.</span>
            </label>
          )}
        </div>
      )}
    </SettingField>
  );
}

/** How each rule type's entries are kept between updates, and which rules beyond plain blocks stay. */
export function RuleHandling({ api }: { api: FeedForm }) {
  const v = api.v;
  const manual = !v.provider;
  const mode = (t: (typeof RULE_TYPES)[number]) => v.modes?.[t]?.mode ?? (t === "browser" ? "drop" : "replace");
  const policies = POLICY_OPTIONS.filter((o) => o !== "browser_changes" || mode("browser") !== "drop");
  const paths = [...RULE_TYPES.map((t) => `modes.${t}`), ...policies.map((o) => `rule_policy.${o}`)];
  return (
    <FormSection
      title="Which rules it keeps"
      description="A change here makes core read the feed's current file again as a new update. It does not download anything."
      errors={api.errorsIn(paths)}
      inherits={!!api.inheritance}
      tally={api.tallyIn(paths)}
    >
      {RULE_TYPES.map((t) => (
        <ModeSetting key={t} api={api} type={t} />
      ))}
      {policies.map((o) => (
        <PolicySetting key={o} api={api} option={o} manual={manual} />
      ))}
    </FormSection>
  );
}

/** A feed's rule handling as a new feed's import picks it: the three keep-or-drop choices alone. */
export function PolicyPicker({ value, onChange }: { value: FeedDef["rule_policy"]; onChange: (v: FeedDef["rule_policy"]) => void }) {
  const v = value ?? {};
  return (
    <fieldset className="space-y-2 rounded-md border p-3">
      <legend className="px-1 text-body font-medium">Rules kept beyond plain blocks</legend>
      {POLICY_OPTIONS.map((o) => {
        const id = `policy-${o}`;
        return (
          <div key={o} className="space-y-1">
            <label htmlFor={id} className="text-body font-medium">
              {POLICY_OPTION_NAME[o]}
            </label>
            <IdSelect
              id={id}
              aria-describedby={`${id}-help`}
              value={v[o] ?? null}
              onChange={(x) => onChange({ ...v, [o]: x as "keep" | "drop" | null })}
              nullable
              noneLabel="Keep (the default for a manual list)"
              options={["keep", "drop"].map((x) => ({ value: x, label: label(POLICY_OPTION, x) }))}
              className="w-full sm:w-80"
            />
            <p id={`${id}-help`} className="text-small text-muted-foreground">
              {POLICY_HELP[o]}
            </p>
          </div>
        );
      })}
    </fieldset>
  );
}
