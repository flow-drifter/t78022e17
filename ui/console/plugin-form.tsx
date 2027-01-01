import { useId, type ReactNode } from "react";
import {
  editOf,
  changesNothing,
  shownOf,
  pluginFieldError,
  pluginFields,
  rawOf,
  type MapRow,
  type PluginEdits,
  type PluginField,
  type PluginRaw,
} from "../src/lib/plugin-config";
import { whyWaiting } from "@/lib/plugins";
import { deepEqual, isPlainObject, omitKey } from "../src/lib/merge";
import { secretRefs } from "../src/lib/secret-refs";
import { escapeControl } from "../src/lib/text";
import { Field } from "../src/live/field";
import { FieldError } from "../src/live/field-error";
import { Choice, FactList, InheritedField, MultiChoice, Note, Toggle, editMark, optionalName } from "./primitives";

/** What was changed of a plugin's settings, and which ones go back to what they inherit. */
export interface PluginDraft {
  edits: PluginEdits;
  reset: readonly string[];
}

/** Chooses a secret. It stores a reference to it, never its value. */
export type SecretPicker = (
  props: Readonly<{ label: string; value: string; optional: boolean; onChange: (reference: string) => void }>,
) => ReactNode;

const jsonText = (value: unknown) => (typeof value === "string" ? value : JSON.stringify(value));

const settingRows = (settings: readonly [string, unknown][]) =>
  settings.map(([key, value]) => ({ label: escapeControl(key), value: escapeControl(jsonText(value)) }));

type Waiting = { module?: string; name?: string | null };

/** The settings of a provider whose plugin can't check a change now. */
export function WaitingSettings({ config, waiting, plugin, action }: Readonly<{ config: Record<string, unknown>; waiting: string; plugin: Waiting; action?: ReactNode }>) {
  return (
    <>
      <Note title="Plugin settings can't be changed now" action={action}>
        <p>{whyWaiting(waiting, plugin)} The plugin has to check every change of these settings.</p>
      </Note>
      <FactList rows={settingRows(Object.entries(config))} />
    </>
  );
}

/** The same for a plugin in the place of a built-in module, whose own version can take the provider over. */
export function WaitingInPlace({ waiting, plugin, action }: Readonly<{ waiting: string; plugin: Waiting; action?: ReactNode }>) {
  return (
    <Note severity="warning" title="Neither the plugin nor Picket's own version runs" action={action}>
      <p>{whyWaiting(waiting, plugin)} You can change the settings to what Picket&rsquo;s own version takes, and then go back to it.</p>
    </Note>
  );
}

let rows = 0;

function MapControl({
  label,
  value,
  inherited,
  onChange,
}: Readonly<{ label: string; value: readonly MapRow[]; inherited: unknown; onChange: (next: readonly MapRow[]) => void }>) {
  const change = (row: MapRow, patch: Partial<MapRow>) => onChange(value.map((r) => (r === row ? { ...r, ...patch } : r)));
  // Core merges an object entry by entry, so an inherited one can only get another value here.
  const kept = (row: MapRow) => isPlainObject(inherited) && Object.hasOwn(inherited, row.id);
  return (
    <div className="plugin-map">
      {value.map((row, i) => (
        <fieldset key={row.id} aria-label={`${label} ${i + 1}`}>
          <input aria-label={`${label} ${i + 1} name`} placeholder="Name" spellCheck={false} readOnly={kept(row)} value={row.name} onChange={(e) => change(row, { name: e.target.value })} />
          <input aria-label={`${label} ${i + 1} value`} placeholder="Value" spellCheck={false} value={row.value} onChange={(e) => change(row, { value: e.target.value })} />
          {!kept(row) && (
            <button type="button" className="text-link" aria-label={`Remove ${label} ${i + 1}`} onClick={() => onChange(value.filter((r) => r !== row))}>
              Remove
            </button>
          )}
        </fieldset>
      ))}
      <button type="button" className="text-link" onClick={() => onChange([...value, { id: `:${++rows}`, name: "", value: "" }])}>
        Add to {label}
      </button>
    </div>
  );
}

function choiceOptions(field: PluginField) {
  const options = field.options.map((o) => ({ ...o, label: escapeControl(o.label) }));
  // A default takes the place of "not set".
  return field.required || field.fallback !== undefined ? options : [{ value: "", label: "Not set" }, ...options];
}

type ControlProps = Readonly<{
  field: PluginField;
  label: string;
  raw: PluginRaw;
  /** What the setting is without a value of its own. */
  inherited: unknown;
  edited: boolean;
  optional: boolean;
  /** Names the message of what is wrong, for a text control. */
  errorId: string | undefined;
  renderSecret: SecretPicker;
  onChange: (raw: PluginRaw) => void;
}>;

function TextControl({ field, label, raw, edited, optional, errorId, onChange }: ControlProps) {
  const text = raw as string;
  const props = {
    "aria-label": optionalName(label, optional),
    "aria-required": field.required || undefined,
    "aria-invalid": errorId ? true : undefined,
    "aria-describedby": errorId,
    spellCheck: false,
    value: text,
    ...editMark(edited),
  };
  if (field.kind === "list" || field.kind === "json") {
    const lines = Math.max(2, Math.min(12, text.split("\n").length + (field.kind === "list" ? 1 : 0)));
    return (
      <textarea
        {...props}
        rows={lines}
        placeholder={field.kind === "list" ? "One on each line" : undefined}
        onChange={(e) => onChange(e.target.value)}
      />
    );
  }
  const number = field.kind === "number" ? { type: "number", min: field.min, max: field.max, step: field.integer ? 1 : "any" } : {};
  return <input {...props} {...number} onChange={(e) => onChange(e.target.value)} />;
}

function PluginControl(props: ControlProps) {
  const { field, label, raw, inherited, edited, optional, renderSecret, onChange } = props;
  switch (field.kind) {
    case "choice":
      return <Choice label={label} value={raw as string} inherited="Choose…" options={choiceOptions(field)} edited={edited} onChange={onChange} />;
    case "choices":
      return (
        <MultiChoice
          label={label}
          noun="values"
          value={raw as readonly string[]}
          options={field.options.map((o) => ({ value: o.value, label: escapeControl(o.label) }))}
          edited={edited}
          onChange={onChange}
        />
      );
    case "map":
      return <MapControl label={label} value={raw as readonly MapRow[]} inherited={inherited} onChange={onChange} />;
    case "secret":
      return <>{renderSecret({ label: optionalName(label, optional), value: raw as string, optional: !field.required, onChange })}</>;
    default:
      return <TextControl {...props} />;
  }
}

/** A default or a preset's value, beside the button that goes back to it. Credentials aren't shown. */
function baselineText(field: PluginField, value: unknown): string | undefined {
  if (field.kind === "secret" || field.kind === "json" || field.kind === "map" || secretRefs(value).size > 0) return undefined;
  if (Array.isArray(value)) return value.map((v) => escapeControl(jsonText(v))).join(", ") || "None";
  const named = field.options.find((o) => o.value === JSON.stringify(value));
  return escapeControl(named?.label ?? jsonText(value));
}

export interface PluginSettingsProps {
  schema: unknown;
  /** A setting can be taken out: another version of the module may refuse whatever it holds. */
  removable?: boolean;
  /** The settings in use, with what they inherit. */
  config: Record<string, unknown>;
  /** The provider's own settings. None for a new one. */
  stored: Record<string, unknown> | undefined;
  /** What the settings are without the provider's own. The schema's defaults, if nothing says otherwise. */
  inherited?: Record<string, unknown>;
  fromPreset?: (key: string) => boolean;
  draft: PluginDraft;
  errors: Record<string, string>;
  renderSecret: SecretPicker;
  onChange: (next: PluginDraft) => void;
}

/** Where a setting's value comes from, and what it is without one of its own. */
function originOf(field: PluginField, { stored = {}, inherited = {}, fromPreset, draft }: PluginSettingsProps) {
  const { key } = field;
  const wasReset = draft.reset.includes(key);
  return {
    baseline: Object.hasOwn(inherited, key) ? inherited[key] : field.fallback,
    wasReset,
    overridden: Object.hasOwn(draft.edits, key) || (!wasReset && Object.hasOwn(stored, key)),
    preset: fromPreset?.(key) ?? false,
  };
}

/**
 * Whether a setting is a box that may stay empty. A choice says "Not set", and one with a default shows that. Where
 * Core keeps a credential hidden, a copy starts with it empty and needs one.
 */
function mayStayEmpty(field: PluginField, baseline: unknown, saved: unknown) {
  return !field.required && saved !== "" && (baseline === undefined || baseline === null) && ["text", "number", "list", "json", "secret"].includes(field.kind);
}

/** The caption of a setting: with what it inherits and the way back to it, if it inherits something. */
function SettingFrame({
  field,
  label,
  optional,
  origin,
  reset,
  children,
}: Readonly<{ field: PluginField; label: string; optional: boolean; origin: ReturnType<typeof originOf>; reset: () => void; children: ReactNode }>) {
  const { baseline, preset, overridden } = origin;
  // The description of a JSON field stands below it.
  const help = field.kind === "json" || !field.help ? undefined : escapeControl(field.help);
  if (baseline !== undefined && baseline !== null) {
    return (
      <InheritedField
        inline
        label={label}
        help={help}
        source={preset ? "Preset" : "Plugin default"}
        resetLabel={preset ? `Reset ${label} to preset` : undefined}
        baseline={baselineText(field, baseline)}
        reset={overridden ? reset : undefined}
      >
        {children}
      </InheritedField>
    );
  }
  // A switch has a caption of its own.
  if (field.kind === "switch") return <>{children}</>;
  return (
    <Field label={label} help={help} optional={optional}>
      {children}
    </Field>
  );
}

function PluginSetting({ described, form }: Readonly<{ described: PluginField; form: PluginSettingsProps }>) {
  const { config, stored, draft, errors, renderSecret, onChange } = form;
  const id = useId();
  const { key } = described;
  const origin = originOf(described, form);
  const { baseline } = origin;
  const saved = Object.hasOwn(config, key) ? config[key] : baseline;
  const value = origin.wasReset ? baseline : saved;
  const edit = draft.edits[key];
  const { field, raw } = shownOf(described, value, edit);
  const label = escapeControl(field.label);
  const optional = mayStayEmpty(field, baseline, saved);
  const error = pluginFieldError(errors, key);
  const errorId = error ? `${id}-error` : undefined;
  // One with a default has a button of its own for that.
  const removes = form.removable && (baseline === undefined || baseline === null) && !origin.wasReset && stored && Object.hasOwn(stored, key);
  const others = omitKey(draft.edits, key);
  const otherResets = draft.reset.filter((k) => k !== key);

  function change(raw: PluginRaw) {
    const next = editOf(field, raw, baseline);
    const same = changesNothing(next, saved);
    // A text that only reads the same stays as it is typed: "1.0" can become "1.05".
    const back = same && deepEqual(raw, rawOf(field, saved));
    onChange({ edits: back ? others : { ...others, [key]: { ...next, same, inherited: baseline } }, reset: otherResets });
  }

  function reset() {
    onChange({ edits: others, reset: stored && Object.hasOwn(stored, key) ? [...otherResets, key] : draft.reset });
  }

  // In a new record everything is unsaved.
  const edited = stored !== undefined && edit !== undefined;
  const help = field.help && escapeControl(field.help);
  return (
    <SettingFrame field={field} label={label} optional={optional} origin={origin} reset={reset}>
      {field.kind === "switch" ? (
        <Toggle label={label} help={help} value={raw === true} edited={edited} onChange={change} />
      ) : (
        <PluginControl field={field} label={label} raw={raw} inherited={baseline} edited={edited} optional={optional} errorId={errorId} renderSecret={renderSecret} onChange={change} />
      )}
      {removes && (
        <button type="button" className="text-link" onClick={reset}>
          Remove {label}
        </button>
      )}
      {/* Its description says which JSON it takes, so it stays in sight. */}
      {field.kind === "json" && help && <small>{help}</small>}
      <FieldError id={errorId} message={error && escapeControl(error)} />
    </SettingFrame>
  );
}

/** The settings form of a plugin's module, made from the description that the plugin gives of its settings. */
export function PluginSettings(form: Readonly<PluginSettingsProps>) {
  const { schema, stored = {}, errors } = form;
  const fields = pluginFields(schema);
  const known = new Set(fields.map((f) => f.key));
  const unknown = Object.entries(stored).filter(([key]) => !known.has(key));
  return (
    <>
      {errors.config && (
        <div role="alert">
          <Note severity="warning" title="The plugin refuses these settings">
            <p>{escapeControl(errors.config)}</p>
          </Note>
        </div>
      )}
      {fields.map((field) => (
        <PluginSetting key={field.key} described={field} form={form} />
      ))}
      {fields.length === 0 && <p>This plugin has no settings.</p>}
      {unknown.length > 0 && (
        <>
          <Note title="Settings that this plugin doesn't describe">
            <p>They may be of another version. They are kept as they are.</p>
          </Note>
          <FactList rows={settingRows(unknown)} />
        </>
      )}
    </>
  );
}
