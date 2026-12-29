import { useId, useState } from "react";
import { ListFilter, ShieldCheck } from "lucide-react";
import type { FeedDef, FeedFormat, ModeSpec, Modes } from "../src/api/schema";
import { feedDefaults } from "../src/test/feed-core";
import { parseCoreDuration } from "../src/lib/duration";
import { Choice, SettingInput, SettingLabel, SettingsGroup, Toggle } from "./shared";

// The fourth output mode is proposed for Core. Keep it local to the preview.
export type FeedModes = Modes & { suricata?: ModeSpec };
type Settings = Pick<FeedDef, "update_gates" | "format_options"> & {
  modes?: FeedModes;
};
const types = { dns: "DNS", ip: "IP", browser: "Browser", suricata: "Suricata (IDS)" };

function initial(feed?: FeedDef): Settings {
  const { update_gates, modes, format_options } = feed ?? {};
  return { update_gates, modes, format_options };
}

export function ruleModes(format: FeedFormat, selected: Settings["modes"]) {
  const defaults = feedDefaults(format, false) as Settings;
  const available = (Object.keys(types) as (keyof typeof types)[]).filter((type) =>
    type === "dns" || (type === "ip" && format !== "hosts") ||
    (type === "browser" && format === "adblock") || (type === "suricata" && format === "suricata"));
  return { available, modes: { ...defaults.modes, ...selected }, types };
}

function scale10(value: number, exponentDelta: number): number {
  if (!Number.isFinite(value)) return value;
  if (value === 0) return 0;
  const [mantissa, exp = "0"] = value.toExponential().split("e");
  return Number(`${mantissa}e${Number(exp) + exponentDelta}`);
}

export function useFeedPolicy(feed: FeedDef | undefined, format: FeedFormat, downloaded: boolean) {
  const id = useId();
  const [draft, setDraft] = useState(() => initial(feed));
  const defaults = feedDefaults(format, !downloaded) as Settings;
  const gates = { ...defaults.update_gates, ...draft.update_gates };
  const { modes, available } = ruleModes(format, draft.modes);
  const limit = scale10(gates.max_change_ratio ?? 0.5, 2);
  const active = available.filter((k) => modes[k]?.mode !== "drop").map((k) => k === "suricata" ? "IDS" : types[k]);

  function changes() {
    if (downloaded) {
      const wait = parseCoreDuration(gates.confirm_after ?? "");
      if (wait === null || wait > 7 * 86400) throw new Error("Enter a confirmation delay of up to 7 days, e.g. 1h.");
      for (const key of available) {
        const expiry = modes[key]?.expire_after;
        if (!expiry) continue;
        const seconds = parseCoreDuration(expiry);
        if (!seconds || seconds < 3600 || seconds > 366 * 86400) throw new Error(types[key] + " expiry must be between 1h and 366d.");
      }
    }
    if (feed) return draft;
    // A new feed can change source and format before it is saved.
    return {
      update_gates: downloaded ? draft.update_gates : undefined,
      modes: downloaded ? Object.fromEntries(available.filter((k) => draft.modes?.[k]).map((k) => [k, draft.modes?.[k]])) : undefined,
      format_options: format === "plain" ? draft.format_options : undefined,
    };
  }

  const subdomains = format === "plain" && (
    <Toggle label="Include subdomains"
      help="A rule for example.org also matches names like news.example.org. Turn this off to match only the exact name."
      value={draft.format_options?.domains_as === "subdomains"}
      onChange={(on) => setDraft({ ...draft, format_options: { ...draft.format_options, domains_as: on ? "subdomains" : "exact" } })} />
  );
  const signatures = format === "suricata" && (
    <div className="meta-row">
      <SettingLabel label="Suricata (IDS)"
        help="Picket publishes the original signatures in the bundle’s .rules file. DNS and IP settings affect only the rules Picket extracts from those signatures." />
      <span>Keep originals</span>
    </div>
  );

  const fields = downloaded && <>
    <SettingsGroup title="Update thresholds" icon={ShieldCheck}
      summary={Number.isFinite(limit) ? `Hold over ${limit}%` : undefined}>
      <div className="field">
        <SettingLabel label="Change limit (%)" htmlFor={id + "limit"}
          help={"Picket adds up additions and removals for each rule type. It holds an update if the count exceeds this share of the previous total and is over " + String(gates.min_change_allowance) + " changes."} />
        <SettingInput id={id + "limit"} aria-label="Change limit (%)" type="number" required step="any" min={0} max={100}
          value={Number.isFinite(limit) ? limit : ""}
          onChange={(e) => setDraft({ ...draft, update_gates: { ...draft.update_gates, max_change_ratio: scale10(e.target.valueAsNumber, -2) } })} />
      </div>
      <div className="field">
        <SettingLabel label="Confirmation delay" htmlFor={id + "confirm"}
          help="After this delay, a check that finds the same or sufficiently similar content can confirm a held update. Time alone does not release it." />
        <input id={id + "confirm"} required value={gates.confirm_after} placeholder="1h"
          onChange={(e) => setDraft({ ...draft, update_gates: { ...draft.update_gates, confirm_after: e.target.value } })} />
        <small>Use minutes, hours or days, up to 7d.</small>
      </div>
    </SettingsGroup>
    <SettingsGroup title="Rule handling" icon={ListFilter} summary={active.join(" · ") || "Ignore all"}>
      {available.map((key) => {
        const mode = modes[key]?.mode ?? "replace";
        return <div className="field" key={key}>
          <SettingLabel label={types[key] + " rules"}
            help={key === "suricata"
              ? "Controls the original signatures published in .rules files. Replace uses the latest signatures, Aggregate keeps missing ones until expiry, and Ignore omits them. DNS and IP rules are independent."
              : "Replace uses only the latest list. Aggregate keeps missing rules until they expire. Ignore skips this rule type."} />
          <Choice label={types[key] + " rules"} value={mode}
            options={[{ value: "replace", label: "Replace" }, { value: "aggregate", label: "Aggregate" }, { value: "drop", label: "Ignore" }]}
            onChange={(value) => {
              // The same choice again keeps its expiry.
              if (value !== mode) setDraft({ ...draft, modes: { ...draft.modes, [key]: { mode: value } } });
            }} />
          {mode === "aggregate" && <div className="field">
            <SettingLabel label={"Expire missing " + types[key] + " rules after"} htmlFor={id + key}
              help="The countdown starts with the first accepted update that omits a rule. Leave blank to keep missing rules indefinitely." />
            <input id={id + key} value={modes[key]?.expire_after ?? ""} placeholder="Never"
              onChange={(e) => setDraft({ ...draft, modes: { ...draft.modes, [key]: { mode, expire_after: e.target.value || null } } })} />
            <small>Use 1h to 366d, or leave blank.</small>
          </div>}
        </div>;
      })}
    </SettingsGroup>
  </>;
  return { fields, formatFields: <>{subdomains}{!downloaded && signatures}</>, changes,
    dirty: JSON.stringify(initial(feed)) !== JSON.stringify(draft), reset: () => setDraft(initial(feed)) };
}
