// The one draft the settings tabs share (DESIGN §6.8): a change on Access is still there after a
// look at Retention, and one save sends every changed setting, each as the key core stores.
import * as React from "react";
import { StaleEntity, StaleSettings, useSaveSettings } from "@/api/queries";
import type { NetworkRef, SettingsView } from "@/api/types";
import { useFormState, type FormApi } from "@/components/patterns/form-shell";
import type { ControlProps } from "@/components/patterns/field";
import { DurationInput } from "@/components/patterns/inputs";
import { SettingField, type Provenance } from "@/components/patterns/setting-field";
import { TagInput } from "@/components/patterns/tag-input";
import { Input } from "@/components/ui/input";
import { NetworkPicker } from "@/features/networks/network-picker";
import { APPLIES_TEXT, RESET, SETTING, changedKeys, changesOf, defaultOf, defaultWords, isDefault, patchOf, resetKeys, sameValue, settingsRefusal, validate, valueWords, valuesOf, type Control, type Settings, type Values } from "./model";

/** A setting another tab or admin changed since the draft was started. */
export interface MovedSetting {
  key: string;
  /** Its value now, in words where it has plain ones. */
  now: string | undefined;
  /** Whether the draft holds another value for it: saving the draft over the change replaces the value it has now. */
  clash: boolean;
}

export interface SettingsFormApi {
  form: FormApi<Values>;
  v: Values;
  /** The values the draft was edited from. */
  saved: Values;
  set: (key: string, value: unknown) => void;
  /** Back to core's default: the save removes the stored value. */
  reset: (key: string) => void;
  prov: (key: string) => Provenance;
  /**
   * One field of a setting stored per field (#71, `crosscheck.max_per_minute`): where its value
   * comes from, by the keys core stores, and its Reset, which sends `null` for that field alone.
   */
  fieldProv: (key: string, field: string, inherited: string) => Provenance;
  resetField: (key: string, field: string) => void;
  field: (key: string) => { id: string; error: string | null };
  /** The keys the draft changes, in the order of the page. */
  changed: string[];
  /** While the draft holds changes: the settings that were changed elsewhere since it was started, in the order of the page. */
  moved: MovedSetting[];
  /** Core refused the save for settings that changed, and they could not be read again to say which. */
  movedUnread: boolean;
}

const NOTHING: Settings = {};

/** How often one save follows the settings' version when nothing the form holds moved. */
const FOLLOWS = 3;

/** The draft over the settings core answered; until they are read, over core's defaults (nothing is editable then). */
export function useSettingsForm(view: SettingsView | undefined): SettingsFormApi {
  const settings = view?.settings ?? NOTHING;
  const saved = React.useMemo(() => valuesOf(settings), [settings]);
  const save = useSaveSettings();
  // What the draft was edited from: the values as they were while the form was last clean, and
  // the version core gave them (A-50). A save names the keys that differ from those values and
  // the version, so core refuses it when the settings moved since; "Save mine over it" sends the
  // same keys without the version, which keeps what changed elsewhere in the other settings.
  const [base, setBase] = React.useState(saved);
  const [baseVersion, setBaseVersion] = React.useState(view?.version);
  const [movedUnread, setMovedUnread] = React.useState(false);
  const form = useFormState<Values>({
    initial: saved,
    validate,
    save: async (values, { overwrite }) => {
      setMovedUnread(false);
      const changes = changesOf(base, values, view?.stored);
      if (Object.keys(changes).length === 0) return;
      let version = overwrite ? undefined : baseVersion;
      for (let attempt = 1; ; attempt++) {
        try {
          await save.mutateAsync({ patch: patchOf(changes), baseVersion: version });
          return;
        } catch (e) {
          if (!(e instanceof StaleSettings)) throw settingsRefusal(e);
          // Core checks the settings as a whole. When none of the settings this form holds
          // moved (the default profile or the LAN CA's zones did, or a change was undone), the
          // draft still stands on what it was edited from: the save is sent again on the
          // version the settings have now.
          const heldMoved = e.current ? changedKeys(base, valuesOf(e.current.settings)).length > 0 : true;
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
  const elsewhere = React.useMemo(() => changedKeys(base, saved), [base, saved]);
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
  const changed = form.dirty ? changedKeys(base, v) : [];
  return {
    form,
    v,
    saved: base,
    set,
    reset: (key) => {
      form.set(key, defaultOf(key));
      if (!resetKeys(v).includes(key)) form.set(RESET, [...resetKeys(v), key]);
    },
    // Real provenance (#71): a setting core stores (`SettingsView.stored`; for the cross-check, any
    // of its fields), or one this draft changes, is set here, even to its default; a Reset one
    // follows the default again.
    // Without core's list (an answer that leaves it out), "Default" means equal to the default.
    prov: (key) => {
      const list = view?.stored;
      const set =
        list === undefined ? !isDefault(key, v[key]) : !resetKeys(v).includes(key) && (list.some((s) => s === key || s.startsWith(`${key}.`)) || changed.includes(key));
      return set ? { source: "override", inherited: defaultWords(key) } : { source: "default" };
    },
    fieldProv: (key, field, inherited) => {
      const full = `${key}.${field}`;
      const list = view?.stored;
      const now = (v[key] as Record<string, unknown> | undefined)?.[field];
      const was = (base[key] as Record<string, unknown> | undefined)?.[field];
      const def = (defaultOf(key) as Record<string, unknown> | undefined)?.[field];
      const set =
        list === undefined ? JSON.stringify(now) !== JSON.stringify(def) : !resetKeys(v).includes(full) && (list.includes(full) || JSON.stringify(now) !== JSON.stringify(was));
      return set ? { source: "override", inherited } : { source: "default" };
    },
    resetField: (key, field) => {
      const full = `${key}.${field}`;
      form.set(key, { ...(v[key] as Record<string, unknown>), [field]: (defaultOf(key) as Record<string, unknown>)[field] });
      if (!resetKeys(v).includes(full)) form.set(RESET, [...resetKeys(v), full]);
    },
    field: form.field,
    changed,
    moved: form.dirty ? elsewhere.map((key) => ({ key, now: valueWords(key, saved[key]), clash: changed.includes(key) && !sameValue(key, v[key], saved[key]) })) : [],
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
    case "networks":
      return <NetworkPicker {...control} addressOnly title={label} label={label} purpose={c.purpose} empty={c.empty} value={(value as NetworkRef[] | null) ?? []} onChange={set} />;
    case "names":
    case "addresses":
      // An address that is not one is named by the form's own check, under the field.
      return <TagInput id={control.id} aria-describedby={control["aria-describedby"]} invalid={control["aria-invalid"]} value={(value as string[] | null) ?? []} onChange={set} placeholder={c.placeholder} />;
    case "path":
      return <Input {...control} className="max-w-xl font-mono" value={(value as string | null) ?? ""} onChange={(e) => set(e.target.value === "" ? null : e.target.value)} placeholder="/etc/picket/…" />;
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
