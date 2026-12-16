// The one draft the settings tabs share (DESIGN §6.8): a change on Access is still there after a
// look at Retention, and one save sends every changed setting, each as the key core stores.
import * as React from "react";
import { StaleEntity, StaleSettings, useSaveSettings } from "@/api/queries";
import type { SettingsView } from "@/api/types";
import { useFormState, type FormApi } from "@/components/patterns/form-shell";
import type { ControlProps } from "@/components/patterns/field";
import { DurationInput } from "@/components/patterns/inputs";
import { SettingField, type Provenance } from "@/components/patterns/setting-field";
import { TagInput } from "@/components/patterns/tag-input";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { APPLIES_TEXT, RESET, SETTING, SETTINGS, changedKeys, changesOf, defaultOf, defaultWords, movedKeys, patchOf, pinMoves, resetKeys, sameValue, settingsRefusal, storedOf, undoesPins, validate, valueWords, valuesOf, type Control, type Settings, type Values } from "./model";

/** A setting another tab or admin changed, pinned or unpinned since the draft was started. */
export interface MovedSetting {
  key: string;
  /** Its value now, in words where it has plain ones. */
  now: string | undefined;
  /** Its value is the same, but it was set here (pinned) or reset to follow the default elsewhere; `both` for fields of one setting. */
  pin: "set" | "reset" | "both" | null;
  /** Whether saving the draft over the change replaces what it has now: the value, or whether it is set here. */
  clash: boolean;
}

export interface SettingsFormApi {
  form: FormApi<Values>;
  v: Values;
  /** The values the draft was edited from. */
  saved: Values;
  set: (key: string, value: unknown) => void;
  /** Back to core's default: the save removes the stored value. */
  reset: (...keys: string[]) => void;
  prov: (key: string) => Provenance;
  /**
   * One field of a setting stored per field (#71, `crosscheck.max_per_minute`): where its value
   * comes from, by the keys core stores, and its Reset, which sends `null` for that field alone.
   */
  fieldProv: (key: string, field: string, inherited: string) => Provenance;
  resetField: (key: string, field: string) => void;
  field: (key: string) => { id: string; error: string | null };
  /** The keys the draft's save sends, in the order of the page. */
  changed: string[];
  /** While the draft holds changes: the settings that were changed elsewhere since it was started, in the order of the page. */
  moved: MovedSetting[];
  /** Core refused the save for settings that changed, and they could not be read again to say which. */
  movedUnread: boolean;
}

const NOTHING: Settings = {};

function pinOf({ set, reset }: ReturnType<typeof pinMoves>): MovedSetting["pin"] {
  if (reset.length === 0) return "set";
  return set.length === 0 ? "reset" : "both";
}

/** How often one save follows the settings' version when nothing the form holds moved. */
const FOLLOWS = 3;

/** The draft over the settings core answered; until they are read, over core's defaults (nothing is editable then). */
export function useSettingsForm(view: SettingsView | undefined): SettingsFormApi {
  const settings = view?.settings ?? NOTHING;
  const stored = view?.stored;
  const saved = React.useMemo(() => valuesOf(settings, stored), [settings, stored]);
  const save = useSaveSettings();
  // What the draft was edited from: the values, with the keys core stored, as they were while the
  // form was last clean, and the version core gave them (A-50). A save names the keys that differ
  // from those and the version, so core refuses it when the settings moved since; "Save mine over
  // it" sends the same keys without the version, which keeps what changed elsewhere in the others.
  const [base, setBase] = React.useState(saved);
  const [baseVersion, setBaseVersion] = React.useState(view?.version);
  const [movedUnread, setMovedUnread] = React.useState(false);
  const form = useFormState<Values>({
    initial: saved,
    validate,
    save: async (values, { overwrite }) => {
      setMovedUnread(false);
      const changes = changesOf(base, values);
      if (Object.keys(changes).length === 0) return;
      let version = overwrite ? undefined : baseVersion;
      for (let attempt = 1; ; attempt++) {
        try {
          await save.mutateAsync({ patch: patchOf(changes), baseVersion: version });
          return;
        } catch (e) {
          if (!(e instanceof StaleSettings)) throw settingsRefusal(e);
          // Core checks the settings as a whole. When none of the settings this form holds
          // moved (the LAN CA's zones did, or a change was undone), the
          // draft still stands on what it was edited from: the save is sent again on the
          // version the settings have now.
          const heldMoved = e.current ? movedKeys(base, valuesOf(e.current.settings, e.current.stored)).length > 0 : true;
          if (e.current && !heldMoved && attempt < FOLLOWS) {
            version = e.current.version;
            continue;
          }
          // Followed as often as it goes and the settings still moved, though none this form holds:
          // there is nothing to show as changed elsewhere, so it says what happened.
          if (e.current && !heldMoved) throw new Error(`The settings kept changing while this was saved (${FOLLOWS} times), though none on this page did. Nothing was saved; save again.`, { cause: e });
          setMovedUnread(e.current === null);
          // The form's "changed elsewhere" choice (FormShell) is told by this error.
          throw new StaleEntity(e.current?.settings);
        }
      }
    },
  });
  const v = form.values;
  const elsewhere = React.useMemo(() => movedKeys(base, saved), [base, saved]);
  if (!form.dirty) {
    if (base !== v) setBase(v);
    if (view && baseVersion !== view.version) setBaseVersion(view.version);
    if (movedUnread) setMovedUnread(false);
  } else if (view && baseVersion !== view.version && elsewhere.length === 0) {
    // The settings moved under the draft, but none this form holds: the draft's base is still true.
    setBaseVersion(view.version);
  }
  const set = (key: string, value: unknown) => {
    form.set(key, value);
    // Editing a setting, or a field of one stored per field, takes back its Reset.
    const was = v[key] as Record<string, unknown> | undefined;
    const edited = (r: string) => r === key || (r.startsWith(`${key}.`) && JSON.stringify((value as Record<string, unknown> | null)?.[r.slice(key.length + 1)]) !== JSON.stringify(was?.[r.slice(key.length + 1)]));
    if (resetKeys(v).some(edited)) form.set(RESET, resetKeys(v).filter((k) => !edited(k)));
  };
  const edited = form.dirty ? changedKeys(base, v) : [];
  const changes = form.dirty ? changesOf(base, v) : {};
  const changed = SETTINGS.map((s) => s.key).filter((k) => Object.hasOwn(changes, k));
  const movedOf = (key: string): MovedSetting => {
    const pins = pinMoves(key, base, saved);
    const valueMoved = !sameValue(key, base[key], saved[key]);
    return {
      key,
      now: valueWords(key, saved[key]),
      pin: valueMoved ? null : pinOf(pins),
      clash: (valueMoved && changed.includes(key) && !sameValue(key, v[key], saved[key])) || undoesPins(key, changes[key], pins),
    };
  };
  return {
    form,
    v,
    saved: base,
    set,
    reset: (...keys) => form.update((x) => ({ ...x, ...Object.fromEntries(keys.map((k) => [k, defaultOf(k)])), [RESET]: [...new Set([...resetKeys(x), ...keys])] })),
    // Real provenance (#71): a setting core stores (`SettingsView.stored`; for the cross-check, any
    // of its fields), or one this draft changes, is set here, even to its default; a Reset one
    // follows the default again.
    prov: (key) => {
      const set = !resetKeys(v).includes(key) && (storedOf(v, key).length > 0 || edited.includes(key));
      return set ? { source: "override", inherited: defaultWords(key) } : { source: "default" };
    },
    fieldProv: (key, field, inherited) => {
      const full = `${key}.${field}`;
      const now = (v[key] as Record<string, unknown> | undefined)?.[field];
      const was = (base[key] as Record<string, unknown> | undefined)?.[field];
      const set = !resetKeys(v).includes(full) && (storedOf(v, key).includes(full) || JSON.stringify(now) !== JSON.stringify(was));
      return set ? { source: "override", inherited } : { source: "default" };
    },
    resetField: (key, field) => {
      const full = `${key}.${field}`;
      form.set(key, { ...(v[key] as Record<string, unknown>), [field]: (defaultOf(key) as Record<string, unknown>)[field] });
      if (!resetKeys(v).includes(full)) form.set(RESET, [...resetKeys(v), full]);
    },
    field: form.field,
    changed,
    moved: form.dirty ? elsewhere.map(movedOf) : [],
    movedUnread: form.dirty && movedUnread,
  };
}

/** A whole number with its unit beside it. Empty is null. */
export function NumberInput({ value, onChange, unit, min, max, placeholder, ...control }: { value: number | null; onChange: (n: number | null) => void; unit?: string; min?: number; max?: number; placeholder?: string } & ControlProps) {
  return (
    <span className="flex items-center gap-2">
      <Input
        {...control}
        type="number"
        inputMode="numeric"
        min={min}
        max={max}
        placeholder={placeholder}
        className="max-w-36"
        value={value ?? ""}
        onChange={(e) => onChange(e.target.value === "" || !Number.isFinite(Number(e.target.value)) ? null : Number(e.target.value))}
      />
      {unit && <span className="text-small text-muted-foreground">{unit}</span>}
    </span>
  );
}


/** The control a setting's registry entry names; none for one its tab draws itself. */
function SettingControl({ c, label, control, value, set }: { c: Control; label: string; control: ControlProps; value: unknown; set: (x: unknown) => void }) {
  switch (c.kind) {
    case "port":
    case "optional-port":
      return <NumberInput {...control} value={value as number | null} onChange={set} min={1} max={65_535} placeholder={c.kind === "optional-port" ? "None" : undefined} />;
    case "int":
      return <NumberInput {...control} value={value as number | null} onChange={set} unit={c.unit} min={c.min} max={c.max} />;
    case "duration":
      return <DurationInput {...control} value={value as string | null} onChange={set} units={c.units} unitLabel={`${label}, unit`} />;
    case "bind":
      return <Input {...control} className="max-w-md font-mono" value={(value as string | null) ?? ""} onChange={(e) => set(e.target.value.trim() || null)} placeholder="All addresses" spellCheck={false} />;
    case "switch":
      return <Switch {...control} checked={value === true} onCheckedChange={set} />;
    case "names":
    case "addresses":
      // An address that is not one is named by the form's own check, under the field.
      return <TagInput id={control.id} aria-describedby={control["aria-describedby"]} invalid={control["aria-invalid"]} value={(value as string[] | null) ?? []} onChange={set} placeholder={c.placeholder} />;
    case "origin":
    case "path":
      return <Input {...control} className="max-w-xl font-mono" value={(value as string | null) ?? ""} onChange={(e) => set(e.target.value === "" ? null : e.target.value)} placeholder={c.kind === "origin" ? "https://files.example" : "/etc/picket/…"} />;
    case "custom":
      return null;
  }
}
/**
 * One setting by its key: label, help, when a change takes effect, where the value comes from
 * and Reset, from the registry. `children` draws the control when the registry's kind is `custom`.
 */
export function Setting({
  api,
  k,
  controlId,
  children,
  effective,
  help,
}: {
  api: SettingsFormApi;
  k: string;
  controlId?: string;
  children?: (control: ControlProps) => React.ReactNode;
  effective?: React.ReactNode;
  /** Words after the registry's help: what the value in front of the user means here. */
  help?: React.ReactNode;
}) {
  const def = SETTING[k];
  if (!def) return null;
  const field = api.field(k);
  const c = def.control;
  const value = api.v[k];
  const set = (x: unknown) => api.set(k, x);
  return (
    <SettingField
      label={def.label}
      help={
        <>
          {def.help}
          {help ? <> {help}</> : null}
          {def.applies ? <> {APPLIES_TEXT[def.applies]}</> : null}
        </>
      }
      id={controlId ?? field.id}
      error={field.error}
      provenance={api.prov(k)}
      onReset={() => api.reset(k)}
      effective={effective}
    >
      {(control) => (children ? children(control) : <SettingControl c={c} label={def.label} control={control} value={value} set={set} />)}
    </SettingField>
  );
}
