import { useLayoutEffect, useState } from "react";
import { Database, ShieldExclamationPoint, ChartNoAxesCombined, FileCheck } from "lucide-react";
import { dnsGroups } from "./dns-groups";
import { defaultGrace } from "./model";
import { icons } from "./icons";
import { parseDuration } from "../src/lib/format";
import { at } from "../src/test/layers";
import fixtures from "virtual:review-data";
import { feedCategories, defaultSafety, type SafetySettings } from "./safety";
import { InlineEdit, MembershipChoices } from "./actions";
import { AlertLink, Note, categoryName, EmptyOverrides, SettingInput, InheritedField, OverrideFilter, Toggle, Choice, editMark } from "./shared";
import type { DetailProps } from "./inventory";

type Field = {
  category?: keyof SafetySettings;
  key: string;
  label: string;
  includes?: string;
  help?: string;
  type?: "days" | "duration" | "toggle" | "group";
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
      {
        key: "dedupe_window", label: "Audit repeat interval", type: "duration",
        help: "How long Core reuses a DNSSEC check for the same answer. New answers can be checked sooner. Enter 1m to 30d, for example 72h.",
      },
      { key: "max_per_minute", label: "Checks per minute", min: 1, max: 100000, help: "Limits DNS lookups for the audit. Further checks wait in a queue." },
    ],
  },
  {
    id: "crosscheck",
    name: "Independent DNS check",
    icon: icons.queries,
    fields: [
      { key: "enabled", label: "Cross-check unsigned answers", type: "toggle",
        help: "When an unsigned reply says a name is missing or points to a block page, Core can ask a second provider in the background. A disagreement raises an alert. The device keeps its original answer." },
      { key: "group", label: "Independent upstream group", type: "group",
        includes: "The second provider sees the names it checks. Choose an encrypted group independent of device DNS." },
    ],
  },
  {
    id: "resolver",
    name: "Core DNS",
    icon: icons.upstreams,
    fields: [
      { key: "resolver", label: "Resolve service hostnames", type: "group",
        includes: "Applies only to direct connections. For proxied requests, the proxy resolves the hostname.",
        help: "Core uses this default for feed downloads, SQS queues and HTTP lookup providers. A provider’s own DNS group takes precedence. Device DNS is unchanged. If the selected group fails, Core won’t fall back to system DNS." },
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
type SectionField = Field & { path: string };

function readSettingValue(obj: unknown, path: string) {
  const raw = at(obj, path === "resolver" ? "resolver.group" : path);
  if (path === "resolver") return typeof raw === "string" ? raw : "system";
  const value = typeof raw === "string" || typeof raw === "number" || typeof raw === "boolean" ? String(raw) : "";
  if (path === "dnssec.dedupe_window") {
    const seconds = parseDuration(value);
    return seconds && seconds % 3600 === 0 ? `${seconds / 3600}h` : value;
  }
  return path.startsWith("retention.") ? value.replace(/d$/, "") : value;
}

function parseSettingPatchValue(edit: Change, type: Field["type"]): unknown {
  if (edit === null) return null;
  if (type === "days") return `${edit}d`;
  if (type) return edit;
  return Number(edit);
}

function validateDurationEdit(edit: Change) {
  if (edit === null) return;
  const seconds = parseDuration(String(edit));
  if (seconds === null || !Number.isInteger(seconds) || seconds < 60 || seconds > 30 * 86400) {
    throw Error("Enter an audit repeat interval from 1m to 30d, for example 72h.");
  }
}

function applySettingFieldToPatch(
  patch: Record<string, Record<string, unknown>>,
  sectionId: string,
  field: SectionField,
  edit: Change,
  retentionKeys: string[],
) {
  if (field.type === "duration") validateDurationEdit(edit);
  const value = parseSettingPatchValue(edit, field.type);
  patch[sectionId] ??= {};
  const group = patch[sectionId];
  // Keep feed checks, raw downloads and DNSSEC results retention independent.
  if (sectionId === "retention" && field.key === "query_logs") {
    for (const key of retentionKeys) {
      if (key !== "feed_checks" && key !== "raw_downloads_previous" && key !== "dnssec_results") group[key] = value;
    }
  } else if (field.key === "audit.enabled") {
    group.audit = { enabled: value };
  } else {
    group[field.key] = value;
  }
}

function buildSettingsPatch(
  sections: { id: string; fields: SectionField[] }[],
  edits: Record<string, Change>,
  retentionKeys: string[],
  crosscheckEnabled: boolean | undefined,
) {
  const patch: Record<string, Record<string, unknown>> = {};
  for (const { id, fields } of sections) {
    for (const field of fields) {
      const edit = edits[field.path];
      if (edit === undefined || field.path === "resolver") continue;
      applySettingFieldToPatch(patch, id, field, edit, retentionKeys);
    }
  }
  if (!crosscheckEnabled && patch.crosscheck) patch.crosscheck.group = null;
  return patch;
}

function SafetyFieldRow({
  category,
  label,
  references,
  safety,
  savedSafety,
  onSelect,
}: {
  category: keyof SafetySettings;
  label: string;
  references: DetailProps["data"]["bundles"];
  safety: SafetySettings;
  savedSafety: SafetySettings;
  onSelect: (ids: string[]) => void;
}) {
  const differs = (base: SafetySettings) => {
    const ids = safety[category];
    return ids.length !== base[category].length || ids.some((id) => !base[category].includes(id));
  };
  const baseline = references
    .filter((b) => defaultSafety[category].includes(b.id))
    .map((b) => b.name)
    .join(", ") || "Off";
  return (
    <InheritedField
      inline
      label={label}
      baseline={baseline}
      reset={differs(defaultSafety) ? () => onSelect(defaultSafety[category]) : undefined}
    >
      <MembershipChoices
        title={label + " reference bundles"}
        options={references}
        selected={safety[category]}
        select={onSelect}
        edited={differs(savedSafety)}
        summary={safety[category].length ? undefined : "Off"}
      />
    </InheritedField>
  );
}

function SettingFieldControl({
  sectionId,
  field,
  value,
  edited,
  groups,
  unavailable,
  createDependency,
  onUpdate,
}: {
  sectionId: string;
  field: SectionField;
  value: string;
  edited: boolean;
  groups: DetailProps["data"]["groups"];
  unavailable: (group: string, crosscheck: boolean) => string | undefined;
  createDependency: DetailProps["createDependency"];
  onUpdate: (next: Change) => void;
}) {
  const { label, type, min, max } = field;
  if (type === "toggle") {
    return <Toggle inline label={label} value={value === "true"} onChange={onUpdate} edited={edited} />;
  }
  if (type === "group") {
    const options = [
      ...(sectionId === "resolver" ? [{ value: "system", label: "Use system DNS" }] : []),
      ...groups.map((g) => ({ value: g.id, label: g.name })),
    ];
    return (
      <Choice
        label={label}
        inherited={sectionId === "resolver" ? undefined : "Select a group"}
        options={options}
        unavailable={(group) => unavailable(group, sectionId === "crosscheck")}
        create={{ page: "groups", open: createDependency, encrypted: true, independent: sectionId === "crosscheck" }}
        value={value}
        onChange={(v) => onUpdate(sectionId === "resolver" && v === "system" ? null : v)}
        edited={edited}
      />
    );
  }
  return (
    <SettingInput
      aria-label={label}
      type={type === "duration" ? "text" : "number"}
      min={type === "duration" ? undefined : min ?? 1}
      max={max}
      required
      value={value}
      onChange={(e) => onUpdate(e.target.value)}
      {...editMark(edited)}
    />
  );
}

export function SystemSettings({ ctx, section }: { ctx: Omit<DetailProps, "nameDraft">; section?: string }) {
  const { data, demo, changed, overridesOnly } = ctx;
  const { settings, stored } = data.settings;
  const [edits, setEdits] = useState<Record<string, Change>>({});
  const [safety, setSafety] = useState(data.safety);
  const references = data.bundles.filter((b) => b.purpose === "reference");
  function differs(category: keyof SafetySettings, base: SafetySettings) {
    const ids = safety[category];
    return ids.length !== base[category].length || ids.some((id) => !base[category].includes(id));
  }
  function modified({ path, category }: { path: string; category?: keyof SafetySettings }) {
    if (category) return differs(category, defaultSafety);
    if (Object.hasOwn(edits, path)) return edits[path] !== null;
    return stored.includes(path);
  }
  const sections = settingsSections.map((s) => ({
    ...s,
    fields: s.fields.map((f) => ({ ...f, path: s.id === "resolver" ? s.id : s.id + "." + f.key })),
  }));

  useLayoutEffect(() => {
    if (section) document.getElementById("settings-" + section)?.scrollIntoView({ block: "start" });
  }, [section]);
  const { encrypted, independent, unavailable } = dnsGroups(data);
  const pause = data.alerts.find((a) => a.kind === "crosscheck_paused" && a.state === "open");
  const enabled = edits["crosscheck.enabled"] === undefined ? settings.crosscheck?.enabled : edits["crosscheck.enabled"] === true;
  const count = sections.flatMap((s) => s.fields)
    .filter((f) => (f.path !== "crosscheck.group" || enabled) && modified(f)).length;
  function update(key: string, next: Change) {
    const changes = { ...edits };
    if (stored.includes(key) ? String(next) === readSettingValue(settings, key) : next === null) Reflect.deleteProperty(changes, key);
    else changes[key] = next;
    if (key === "crosscheck.enabled" && !next) {
      if (!stored.includes("crosscheck.group")) Reflect.deleteProperty(changes, "crosscheck.group");
      if (!stored.includes(key)) Reflect.deleteProperty(changes, key);
      else changes[key] = null;
    }
    setEdits(changes);
  }
  function validateGroupSelections() {
    const second = edits["crosscheck.group"] === undefined ? settings.crosscheck?.group : edits["crosscheck.group"];
    // A saved, paused group must not prevent changes to unrelated settings.
    if (enabled && !(pause && second === settings.crosscheck?.group) && !independent.some((g) => g.id === second)) {
      throw Error("Choose an independent encrypted upstream group for cross-checks.");
    }
    const audit = edits["dnssec.group"] === undefined
      ? settings.dnssec?.group
      : edits["dnssec.group"] ?? readSettingValue(defaults, "dnssec.group");
    if (audit && !encrypted.some((g) => g.id === audit)) {
      throw Error("Choose an encrypted group accessible to Core for the DNSSEC audit.");
    }
    if (edits.resolver && !encrypted.some((g) => g.id === edits.resolver)) {
      throw Error("Choose an encrypted upstream group accessible to Core.");
    }
  }
  function apply() {
    validateGroupSelections();
    const patch = buildSettingsPatch(sections, edits, Object.keys(settings.retention ?? {}), enabled);
    demo.saveSettings(patch, safety, edits.resolver as string | null | undefined);
    setEdits({});
    changed("Changes saved");
  }
  const shown = sections
    .map((s) => ({
      ...s,
      fields: s.fields.filter((f) => {
        if (f.path === "crosscheck.group") return enabled;
        if (!overridesOnly || modified(f)) return true;
        return f.category ? differs(f.category, data.safety) : Object.hasOwn(edits, f.path);
      }),
    }))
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
            {fields.map((field) => {
              if (field.category) {
                const category = field.category;
                return (
                  <SafetyFieldRow
                    key={field.path}
                    category={category}
                    label={field.label}
                    references={references}
                    safety={safety}
                    savedSafety={data.safety}
                    onSelect={(ids) => setSafety({ ...safety, [category]: ids })}
                  />
                );
              }
              const edited = Object.hasOwn(edits, field.path);
              const baseline = readSettingValue(defaults, field.path);
              const value = edited ? String(edits[field.path] ?? baseline) : readSettingValue(settings, field.path);
              return (
                <InheritedField
                  key={field.path}
                  label={field.label}
                  inline
                  baseline={field.path === "resolver" ? "Use system DNS" : baseline}
                  description={field.includes}
                  help={field.help}
                  reset={modified(field) ? () => update(field.path, null) : undefined}
                >
                  <SettingFieldControl
                    sectionId={id}
                    field={field}
                    value={value}
                    edited={edited}
                    groups={data.groups}
                    unavailable={unavailable}
                    createDependency={ctx.createDependency}
                    onUpdate={(next) => update(field.path, next)}
                  />
                </InheritedField>
              );
            })}
            {id === "crosscheck" && pause && enabled && (
              <Note severity="warning" title="Checks paused" action={<AlertLink alert={pause} go={ctx.go} />}>
                Device DNS uses the same provider. Checks resume automatically when the providers are separate.
              </Note>
            )}
          </section>
        ))}
      </InlineEdit>
    </div>
  );
}
