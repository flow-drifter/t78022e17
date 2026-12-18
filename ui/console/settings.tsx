import { useLayoutEffect, useState } from "react";
import { Database, ShieldExclamationPoint, ChartNoAxesCombined, FileCheck } from "lucide-react";
import { defaultGrace } from "./model";
import { icons } from "./icons";
import { at } from "../src/test/layers";
import fixtures from "virtual:review-data";
import { feedCategories, defaultSafety, type SafetySettings } from "./safety";
import { InlineEdit, MembershipChoices } from "./actions";
import { categoryName, EmptyOverrides, SettingInput, InheritedField, OverrideFilter, Toggle, Choice, editMark } from "./shared";
import type { DetailProps } from "./inventory";

type Field = {
  category?: keyof SafetySettings;
  key: string;
  label: string;
  includes?: string;
  help?: string;
  type?: "days" | "toggle" | "group";
  min?: number;
  max?: number;
};
export const settingsSections: { id: string; name: string; icon: typeof Database; fields: Field[] }[] = [
  {
    id: "retention",
    name: "Data retention",
    icon: Database,
    fields: [
      {
        key: "query_logs", label: "Short-term storage (days)", type: "days", max: 366,
        includes: "Query logs, trial matches, detailed metrics and feed updates.",
      },
      {
        key: "feed_checks", label: "Long-term storage (days)", type: "days", max: 366,
        includes: "Feed checks, change summaries and resolved alerts. The clock starts when an alert is resolved.",
      },
    ],
  },
  {
    id: "feeds",
    name: "Feed limits",
    icon: icons.feeds,
    fields: [
      { key: "max_download_mib", label: "Maximum download (MiB)", help: "The maximum size of one feed file after decompression. Larger updates are rejected." },
      { key: "max_per_provider", label: "Feeds per provider", help: "Limits how many feeds one provider can create. You can still browse its other discovered files." },
    ],
  },
  {
    id: "safety",
    name: "Safety checks",
    icon: ShieldExclamationPoint,
    fields: feedCategories.map((category) => ({ key: category, category, label: categoryName(category) })),
  },
  {
    id: "alerts",
    name: "Alerts",
    icon: icons.alerts,
    fields: [
      { key: "feed_stale_days", label: "Stale feed threshold (days)", help: "Picket compares each feed with its usual update pattern. This sets the expected days between false alarms for that feed. A higher value alerts later." },
      { key: "evidence_per_alert", label: "Evidence records per alert", help: "The maximum number of query records saved with each alert. These copies remain after the query log expires.", min: 2 },
      { key: "evidence_total_mib", label: "Evidence storage (MiB)", help: "Disk space shared by all alert evidence. If it fills, new alerts can arrive without a saved copy of the query." },
    ],
  },
  {
    id: "firewall",
    name: "Destination firewall",
    icon: icons.networks,
    fields: [{
      key: "grace_s", label: "Grace after DNS expiry (seconds)", min: 0, max: 86400,
      help: "Applies to every network that allows addresses from DNS answers. Keep an address allowed for this many extra seconds after the DNS answer expires. Set 0 for no extra time.",
    }],
  },
  {
    id: "dnssec",
    name: "DNSSEC audit",
    icon: FileCheck,
    fields: [
      { key: "audit.enabled", label: "Enable DNSSEC audit", help: "Core checks DNSSEC signatures after the device receives its answer. A failed check raises an alert without delaying the reply.", type: "toggle" },
      { key: "group", label: "Upstream group", help: "Core asks these servers for the keys needed to verify signatures. The servers can see which names Core checks.", type: "group" },
      { key: "max_per_minute", label: "Checks per minute", help: "Limits DNS lookups for the audit. Further checks wait in a queue." },
    ],
  },
  {
    id: "metrics",
    name: "Metrics endpoint",
    icon: ChartNoAxesCombined,
    fields: [
      { key: "enabled", label: "Enable metrics endpoint", help: "Allows monitoring systems to read /metrics without signing in. Only expose this port to trusted networks.", type: "toggle" },
      { key: "port", label: "Port", max: 65535 },
    ],
  },
];

const defaults = { ...(at(fixtures["/settings"], "settings") as object), firewall: { grace_s: defaultGrace } };
type Change = string | boolean | null;
export function SystemSettings({ ctx, section }: { ctx: Omit<DetailProps, "nameDraft">; section?: string }) {
  const { data, demo, changed, overridesOnly } = ctx;
  const { settings, stored } = data.settings;
  const [edits, setEdits] = useState<Record<string, Change>>({});
  const read = (obj: unknown, path: string) => String(at(obj, path)).replace(/(\d)d$/, "$1");
  const [safety, setSafety] = useState(data.safety);
  const references = data.bundles.filter((b) => b.purpose === "reference");
  function differs(category: keyof SafetySettings, base: SafetySettings) {
    const ids = safety[category];
    return ids.length !== base[category].length || ids.some((id) => !base[category].includes(id));
  }
  const modified = ({ path, category }: { path: string; category?: keyof SafetySettings }) =>
    category ? differs(category, defaultSafety) : Object.hasOwn(edits, path) ? edits[path] !== null : stored.includes(path);
  const sections = settingsSections.map((s) => ({ ...s, fields: s.fields.map((f) => ({ ...f, path: s.id + "." + f.key })) }));
  const count = sections.flatMap((s) => s.fields).filter((f) => modified(f)).length;
  useLayoutEffect(() => {
    if (section) document.getElementById("settings-" + section)?.scrollIntoView({ block: "start" });
  }, [section]);
  function update(key: string, next: Change) {
    const changes = { ...edits };
    if (stored.includes(key) ? String(next) === read(settings, key) : next === null) Reflect.deleteProperty(changes, key);
    else changes[key] = next;
    setEdits(changes);
  }
  function apply() {
    const patch: Record<string, Record<string, unknown>> = {};
    for (const { id, fields } of sections)
      for (const { path, key, type } of fields) {
        const edit = edits[path];
        if (edit === undefined) continue;
        const value = edit === null ? null : type === "days" ? `${edit}d` : type ? edit : Number(edit);
        const group = (patch[id] ??= {});
        // The demo API still exposes one duration per record type. Keep its count limits independent.
        if (id === "retention" && key === "query_logs") {
          for (const field of Object.keys(settings.retention ?? {})) {
            if (field !== "feed_checks" && field !== "raw_downloads_previous") group[field] = value;
          }
        } else if (key === "audit.enabled") group.audit = { enabled: value };
        else group[key] = value;
      }
    demo.saveSettings(patch, safety);
    setEdits({});
    changed("Changes saved");
  }
  const shown = sections
    .map((s) => ({ ...s, fields: s.fields.filter((f) => !overridesOnly || modified(f)) }))
    .filter((s) => s.fields.length);
  return (
    <div className="system-settings">
      <div className="page-heading">
        <h1>Settings</h1>
        <OverrideFilter ctx={ctx} count={count} />
      </div>
      <InlineEdit
        dirty={!!Object.keys(edits).length || feedCategories.some((c) => differs(c, data.safety))}
        cancel={() => {
          setEdits({});
          setSafety(data.safety);
        }}
        apply={apply}
      >
        {!shown.length && <EmptyOverrides showAll={ctx.toggleOverrides} />}
        {shown.map(({ id, name, fields, icon: Icon }) => (
          <section key={id} id={"settings-" + id}>
            <h2>
              <Icon size={16} aria-hidden />
              {name}
            </h2>
            {id === "safety" && (
              <p>
                Choose reference bundles for unassigned feeds and feeds used for blocking. Matches raise alerts without changing
                DNS answers.
              </p>
            )}
            {fields.map(({ label, path, type, min, max, category, includes, help }) => {
              if (category) {
                const select = (ids: string[]) => setSafety({ ...safety, [category]: ids });
                return (
                  <InheritedField
                    key={path}
                    inline
                    label={label}
                    baseline={
                      references
                        .filter((b) => defaultSafety[category].includes(b.id))
                        .map((b) => b.name)
                        .join(", ") || "Off"
                    }
                    reset={differs(category, defaultSafety) ? () => select(defaultSafety[category]) : undefined}
                  >
                    <MembershipChoices
                      title={label + " reference bundles"}
                      options={references}
                      selected={safety[category]}
                      select={select}
                      edited={differs(category, data.safety)}
                      summary={safety[category].length ? undefined : "Off"}
                    />
                  </InheritedField>
                );
              }
              const edited = Object.hasOwn(edits, path);
              const baseline = read(defaults, path);
              const value = edited ? String(edits[path] ?? baseline) : read(settings, path);
              return (
                <InheritedField
                  key={path}
                  label={label}
                  inline
                  baseline={baseline}
                  description={includes}
                  help={help}
                  reset={modified({ path }) ? () => update(path, null) : undefined}
                >
                  {type === "toggle" ? (
                    <Toggle inline label={label} value={value === "true"} onChange={(v) => update(path, v)} edited={edited} />
                  ) : type === "group" ? (
                    <Choice
                      label={label}
                      options={data.groups.map((g) => [g.id, g.name])}
                      create={{ page: "groups", open: ctx.createDependency }}
                      value={value}
                      onChange={(v) => update(path, v)}
                      edited={edited}
                    />
                  ) : (
                    <SettingInput
                      aria-label={label}
                      type="number"
                      min={min ?? 1}
                      max={max}
                      required
                      value={value}
                      onChange={(e) => update(path, e.target.value)}
                      {...editMark(edited)}
                    />
                  )}
                </InheritedField>
              );
            })}
          </section>
        ))}
      </InlineEdit>
    </div>
  );
}
