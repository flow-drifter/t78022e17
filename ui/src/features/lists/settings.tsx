// One setting of a Lists-area form, written down as data (DESIGN §6.3): its label, what it does,
// its control with the unit beside it, where the value comes from, and Reset. The four forms of
// the area list their settings this way so each reads the same.
import * as React from "react";
import { useDraft } from "@/components/patterns/drafts";
import { FormSection, type Applies } from "@/components/patterns/form";
import { DurationInput } from "@/components/patterns/inputs";
import { IdSelect, type SelectOption } from "@/components/patterns/select";
import { overriddenOf, type Overridden } from "@/components/patterns/overrides";
import { SettingField } from "@/components/patterns/setting-field";
import { TagInput } from "@/components/patterns/tag-input";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import { Switch } from "@/components/ui/switch";
import { formatNumber, formatPercent, formatSeconds, parseDuration } from "@/lib/format";
import { under } from "./inherit";
import type { ListsFormApi, ListsKind } from "./entity-form";

type Control =
  | { kind: "text"; mono?: boolean; placeholder?: string }
  /** A whole number with its unit. `none` is what an empty field (null) means, when null is allowed. */
  | { kind: "number"; unit: string; none?: string; min?: number }
  /** A share from 0 to 1, typed and shown as a percentage. `none`: what null means. */
  | { kind: "percent"; none?: string }
  | { kind: "duration"; units?: readonly ("s" | "m" | "h" | "d")[] }
  | { kind: "switch"; on: string; off: string }
  /** `unset`: the option in effect while the object says none, shown instead of an empty choice (it is not written until chosen). */
  | { kind: "select"; options: SelectOption[]; unset?: string }
  | { kind: "tags"; placeholder?: string; suggestions?: string[] };

export interface SettingSpec {
  path: string;
  label: string;
  help: React.ReactNode;
  control: Control;
  /** Whether the setting does anything for this entity; when not, it is left out. */
  applies?: Applies;
  /** A value with no default to fall back to (a name): shown without where it comes from or Reset. */
  own?: boolean;
}

function scalarText(value: unknown, fallback = ""): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (value === null || value === undefined) return fallback;
  return JSON.stringify(value);
}

/** A setting's value in words, as its control would show it. */
export function sayValue(spec: Pick<SettingSpec, "control">, value: unknown): string {
  const c = spec.control;
  if (c.kind === "number") return value === null || value === undefined ? (c.none ?? "none") : `${formatNumber(value as number)} ${c.unit}`;
  if (c.kind === "percent") return value === null || value === undefined ? (c.none ?? "none") : formatPercent(value as number, 2);
  if (c.kind === "duration") return formatSeconds(parseDuration(value as string));
  if (c.kind === "switch") return value ? c.on : c.off;
  if (c.kind === "select") return c.options.find((o) => o.value === value)?.label ?? scalarText(value, "none");
  if (c.kind === "tags") return (value as string[] | null | undefined)?.join(", ") || "none";
  return scalarText(value) || "empty";
}

/**
 * What a form overrides, setting by setting: `settingOf` is the setting a path belongs to (a module
 * setting for a path inside it), or null for one that is the object's own choice and inherits from
 * nothing. `say` words a setting's value.
 */
export function overriddenIn<K extends ListsKind>(api: ListsFormApi<K>, { settingOf = (p) => p, label, say }: { settingOf?: (path: string) => string | null; label: (path: string) => string; say: (path: string, v: unknown) => string }): Overridden[] {
  const paths = [...new Set((api.inheritance?.overrides ?? []).map(settingOf).filter((p): p is string => p !== null))];
  return overriddenOf(paths.map((p) => ({ key: p, label: label(p), now: say(p, api.get(p)), provenance: api.prov(p, (v) => say(p, v)) })));
}

/** What a card of the Settings tab says beside its sentence, for the settings at `paths`: `overridden` are the form's (`overriddenIn`). */
export function marksIn<K extends ListsKind>(api: ListsFormApi<K>, paths: readonly string[], overridden: Overridden[]) {
  return { errors: api.errorsIn(paths), dirty: api.dirtyIn(paths), overridden: overridden.filter((o) => paths.some((p) => under(o.key, p))).length };
}

/** The module setting a path of a provider's `config` is in (`config.rules`), or the path itself. */
export const moduleSettingOf = (path: string) => (path.startsWith("config.") ? path.split(".").slice(0, 2).join(".") : path);

/** A number typed as text: what was typed stays while it is not a number, and the value follows when it is. */
function NumberText({
  value,
  onChange,
  scale = 1,
  min = 0,
  nullable,
  suffix,
  ...control
}: { value: number | null | undefined; onChange: (v: number | null) => void; scale?: number; min?: number; nullable: boolean; suffix: string } & Record<string, unknown>) {
  const show = (n: number | null | undefined) => (n === null || n === undefined ? "" : String(Number((n * scale).toPrecision(10))));
  const [text, setText] = React.useState(show(value));
  const [seen, setSeen] = React.useState(value);
  if (seen !== value) {
    setSeen(value);
    const mine = text.trim() === "" ? null : Number(text) / scale;
    if (mine !== value && !(Number.isNaN(mine) && value === null)) setText(show(value));
  }
  // Text that is not a number the setting takes is not in the form's value: it is unsaved work
  // all the same, so the form says so, does not save past it, and Discard changes drops it.
  // An empty box is the same for a setting that must have a number: the value stays what it was
  // (it is not turned into the least value, which would be typed back into the box).
  const typed = Number(text) / scale;
  const unread = text.trim() === "" ? !nullable && value !== null && value !== undefined : Number.isNaN(typed) || typed < min;
  useDraft(unread);
  return (
    <span className="flex items-center gap-2">
      <Input
        {...control}
        inputMode="decimal"
        className="w-32 tabular-nums"
        value={text}
        onChange={(e) => {
          const t = e.target.value;
          setText(t);
          if (t.trim() === "") {
            if (nullable) onChange(null);
            return;
          }
          const n = Number(t);
          if (!Number.isNaN(n) && n >= min) onChange(Number((n / scale).toPrecision(10)));
        }}
      />
      <span className="text-small text-muted-foreground">{suffix}</span>
      {unread && (
        <span role="alert" className="text-small text-critical-foreground">
          {text.trim() === "" ? "Type a number." : "Not a number this setting takes."}
        </span>
      )}
    </span>
  );
}

/** The option a choice would inherit, and from where, for the list to mark. */
function inheritedOption<K extends ListsKind>(api: ListsFormApi<K>, path: string) {
  const i = api.inheritance;
  const value = i?.inherited(path);
  return i && typeof value === "string" ? { value, from: i.origin(path).source } : undefined;
}

/** One setting, from its spec, bound to the form. */
export function Setting<K extends ListsKind>({ api, spec }: { api: ListsFormApi<K>; spec: SettingSpec }) {
  const value = api.get(spec.path);
  const c = spec.control;
  const f = api.field(spec.path);
  // A control that does not apply to this object is absent (DESIGN §6.8).
  if (spec.applies && !spec.applies.applies) return null;
  const set = (x: unknown) => api.set(spec.path, x);
  return (
    <SettingField
      label={spec.label}
      help={spec.help}
      id={f.id}
      error={f.error}
      provenance={spec.own ? undefined : api.prov(spec.path, (def) => sayValue(spec, def))}
      onReset={spec.own ? undefined : () => api.reset(spec.path)}
      copied={!api.inheritance}
    >
      {(control) => {
        if (c.kind === "text") return <Input {...control} value={(value as string | null) ?? ""} placeholder={c.placeholder} className={cn("max-w-xl", c.mono && "font-mono")} autoComplete="off" onChange={(e) => set(e.target.value)} />;
        if (c.kind === "number") return <NumberText {...control} value={value as number | null} onChange={set} nullable={c.none !== undefined} min={c.min ?? 0} suffix={c.none !== undefined ? `${c.unit}; empty: ${c.none}` : c.unit} />;
        if (c.kind === "percent") return <NumberText {...control} value={value as number | null} onChange={set} scale={100} nullable={c.none !== undefined} suffix={c.none !== undefined ? `%; empty: ${c.none}` : "%"} />;
        if (c.kind === "duration") return <DurationInput {...control} value={value as string} units={c.units} onChange={(d) => set(d ?? "")} unitLabel={`${spec.label}: unit`} />;
        if (c.kind === "switch")
          return (
            <span className="flex items-center gap-2 text-body">
              <Switch {...control} checked={!!value} onCheckedChange={set} />
              <span>{value ? c.on : c.off}</span>
            </span>
          );
        if (c.kind === "select") return <IdSelect {...control} value={(value as string | null | undefined) ?? c.unset ?? ""} onChange={(x) => set(x)} options={c.options} inherited={spec.own ? undefined : inheritedOption(api, spec.path)} className="w-full sm:w-80" />;
        return <TagInput id={control.id} aria-describedby={control["aria-describedby"]} invalid={control["aria-invalid"]} value={(value as string[] | null) ?? []} onChange={set} placeholder={c.placeholder} suggestions={c.suggestions} />;
      }}
    </SettingField>
  );
}

/** A form section of settings from their specs: collapsed (advanced) sections say which settings differ from the default. */
export function SettingsSection<K extends ListsKind>({
  api,
  title,
  description,
  specs,
  advanced,
  step,
  warning,
  children,
}: {
  api: ListsFormApi<K>;
  title: string;
  description?: React.ReactNode;
  specs: SettingSpec[];
  advanced?: boolean;
  step?: string;
  warning?: string | null;
  children?: React.ReactNode;
}) {
  const live = specs.filter((s) => !s.applies || s.applies.applies);
  return (
    <FormSection
      title={title}
      description={description}
      advanced={advanced}
      step={step}
      inherits={!!api.inheritance}
      tally={api.tallyIn(live.filter((s) => !s.own).map((s) => s.path))}
      warning={warning}
      errors={api.errorsIn(specs.map((s) => s.path))}
      notes={advanced ? api.notesIn(live.map((s) => ({ path: s.path, label: s.label, say: (v: unknown) => sayValue(s, v) }))) : []}
    >
      {live.map((s) => (
        <Setting key={s.path} api={api} spec={s} />
      ))}
      {children}
    </FormSection>
  );
}
