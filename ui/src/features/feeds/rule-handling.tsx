// Which of a file's rules a feed keeps (feeds.md §2, §8): per rule type, whether its entries are
// replaced by each update, kept adding to, or not stored; and the three kinds of rule beyond a
// plain block that a feed keeps or drops. A control for something that cannot apply is absent
// (DESIGN §6.8).
import { FormSection } from "@/components/patterns/form";
import { IdSelect } from "@/components/patterns/select";
import { SettingField } from "@/components/patterns/setting-field";
import type { FeedDef } from "@/api/types";
import { FEED_MODE, POLICY_OPTION, RULE_TYPE, label, term } from "@/lib/terms";
import { Setting, type SettingSpec } from "@/features/lists/settings";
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

/** One of the three keep-or-drop choices. Its default differs for a manual list. */
function PolicySetting({ api, option, manual }: { api: FeedForm; option: PolicyOptionName; manual: boolean }) {
  const path = `rule_policy.${option}`;
  const value = (api.get(path) as string | null | undefined) ?? null;
  const def = policyDefault(option, manual);
  const f = api.field(path);
  // Live defaults (#70): core says whether the feed sets the option or inherits the default, and
  // Reset takes the option out, so the feed follows the release's default again.
  const live = !!api.inheritance;
  return (
    <SettingField
      label={POLICY_OPTION_NAME[option] ?? option}
      help={POLICY_HELP[option]}
      id={f.id}
      error={f.error}
      provenance={
        live
          ? api.prov(path, (v) => label(POLICY_OPTION, typeof v === "string" ? v : def))
          : // Without core's provenance: "Set here" is a value that differs from the default.
            value === null || value === def
            ? { source: "default" }
            : { source: "override", inherited: label(POLICY_OPTION, def) }
      }
      onReset={() => (live ? api.reset(path) : api.set(path, (api.saved?.rule_policy as Record<string, unknown> | null | undefined)?.[option] === def ? def : null))}
      live={live}
    >
      {(control) => (
        <IdSelect
          {...control}
          value={value}
          onChange={(v) => (v === null && live ? api.reset(path) : api.set(path, v))}
          nullable={!live}
          noneLabel={`${label(POLICY_OPTION, def)} (the default for ${manual ? "a manual list" : "a provider's feed"})`}
          options={["keep", "drop"].map((v) => ({ value: v, label: label(POLICY_OPTION, v) }))}
          className="w-full sm:w-80"
        />
      )}
    </SettingField>
  );
}

/** How each rule type's entries are kept between updates, and which rules beyond plain blocks stay. */
export function RuleHandling({ api }: { api: FeedForm }) {
  const v = api.v;
  const manual = !v.provider;
  const mode = (t: (typeof RULE_TYPES)[number]) => v.modes?.[t]?.mode ?? (t === "browser" ? "drop" : "replace");
  const specs: SettingSpec[] = RULE_TYPES.flatMap((t) => [
    {
      path: `modes.${t}.mode`,
      label: `${label(RULE_TYPE, t)} rules`,
      help: (
        <>
          {term(RULE_TYPE, t).help} {term(FEED_MODE, mode(t)).help}
        </>
      ),
      control: { kind: "select" as const, options: MODE_OPTIONS },
    },
    {
      path: `modes.${t}.expire_after`,
      label: `${label(RULE_TYPE, t)} entries are removed after`,
      help: "How long an entry stays after the first accepted update that no longer has it.",
      control: { kind: "duration" as const, units: ["h", "d"] as const },
      applies: mode(t) === "aggregate" ? { applies: true as const } : { applies: false as const, reason: "Only for a rule type that keeps adding." },
    },
  ]);
  const paths = [...specs.map((s) => s.path), ...POLICY_OPTIONS.map((o) => `rule_policy.${o}`)];
  return (
    <FormSection
      title="Which rules it keeps"
      description="A change here makes core read the feed's current file again as a new update. It does not download anything."
      errors={api.errorsIn(paths)}
    >
      {specs.map((s) => (
        <Setting key={s.path} api={api} spec={s} />
      ))}
      {POLICY_OPTIONS.filter((o) => o !== "browser_changes" || mode("browser") !== "drop").map((o) => (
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
