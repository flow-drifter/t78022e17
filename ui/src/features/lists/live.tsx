// What every page of an entity with live defaults shows the same way (#12, decision record 0220;
// DESIGN §6.3 "Live defaults"): where its settings come from (the chain, "Preset: Quad9
// (`quad9`)"), a preset's parameters, Change preset… with a preview of what changes, and Remove
// preset with what stops being inherited. Lookup providers, upstreams, upstream groups and feed
// providers use them.
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowRightIcon, ChevronDownIcon, PencilIcon, XIcon } from "lucide-react";
import { Field } from "@/components/patterns/field";
import { IdSelect } from "@/components/patterns/select";
import { CompareOverrides, overriddenOf, type Overridden } from "@/components/patterns/overrides";
import { SchemaForm } from "@/components/schema-form/schema-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { errorMessage } from "@/api/errors";
import type { ResolvedLayer, ResolvedView } from "@/api/types";
import { humanize } from "@/lib/format";
import { deref, type SchemaObject, type SchemaRoot } from "@/lib/schema";
import { cn } from "@/lib/utils";
import { Choice } from "@/features/network/choice";
import type { Provenance } from "@/components/patterns/setting-field";
import { at, isPlain, originOf, presetLayer, sameJson, tallyOf, tallyWords, type Layers, type Origin, type PresetRef } from "./inherit";

/** "Preset: Quad9 (quad9)" as text, for a sentence or an accessible name. */
export const presetText = (title: string, id: string | null | undefined) => (id && id !== title ? `Preset: ${title} (${id})` : `Preset: ${title}`);

/**
 * A preset by its title and id: "Preset: Quad9 (`quad9`)". Always "Preset", never "Inherits from
 * Quad9": next to an object that is itself called Quad9 that reads as one object inheriting
 * from another.
 */
export function PresetName({ title, id, className }: { title: string; id?: string | null; className?: string }) {
  return (
    <span className={className} data-slot="preset-name">
      Preset: {title}
      {id && id !== title ? (
        <>
          {" "}
          (<span className="font-mono">{id}</span>)
        </>
      ) : null}
    </span>
  );
}

/** One layer of a chain in words: Picket's defaults, the preset, or the object itself with how much it sets. */
function layerChip(l: ResolvedLayer, own: string, set: number, preset: (l: ResolvedLayer) => React.ReactNode) {
  if (l.layer === "defaults") return "Picket's defaults";
  if (l.layer === "preset") return preset(l);
  return set === 0 ? `${own} (nothing overridden)` : `${own} (${set} overridden)`;
}

/**
 * The chain of layers an object's values come from, first to last: "Picket's defaults → Preset:
 * Quad9 (`quad9`) → this group (2 set here)". `preset` draws the preset's chip (a link to where
 * presets are described, where there is one).
 */
export function InheritsChain({ chain, own, set, preset }: { chain: ResolvedLayer[]; own: string; set: number; preset?: (l: ResolvedLayer) => React.ReactNode }) {
  const chip = preset ?? ((l: ResolvedLayer) => <PresetName title={l.title || l.id || ""} id={l.id} />);
  return (
    <ol aria-label="Where its settings come from" className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-small" data-slot="chain">
      {chain.map((l, i) => (
        <li key={`${l.layer}-${i}`} className="flex items-center gap-1.5">
          {i > 0 && <ArrowRightIcon className="size-3.5 text-muted-foreground" aria-label="then" />}
          <span className={cn("rounded-md border px-2 py-0.5", l.layer !== "defaults" && l.layer !== "preset" && set > 0 && "border-primary")}>{layerChip(l, own, set, chip)}</span>
        </li>
      ))}
    </ol>
  );
}

/**
 * "Inherits from" (#12), in one line above the settings: the chain, and at its end Compare overrides
 * while there are any and the page's preset actions (`actions`, a `PresetMenu`). `children` is what
 * has to be said under it now: why a named preset is not applied, what a chosen one does on save.
 */
export function InheritsPanel({
  view,
  own,
  what,
  items,
  onInherit,
  preset,
  actions,
  children,
}: {
  /** The view the chain is read from: the saved object's, or the draft's while it names another preset. */
  view: Pick<ResolvedView, "chain">;
  /** The object in the chain: "This group". */
  own: string;
  /** The object in a sentence: "group". */
  what: string;
  /** The settings it overrides. */
  items: Overridden[];
  /** Takes these overrides out of the draft, in one change. */
  onInherit: (keys: string[]) => void;
  preset?: (l: ResolvedLayer) => React.ReactNode;
  actions?: React.ReactNode;
  children?: React.ReactNode;
}) {
  const heading = React.useId();
  return (
    <section aria-labelledby={heading} data-slot="inherits" className="min-w-0 space-y-2 rounded-lg border bg-card px-3 py-2">
      <div className="flex min-h-8 flex-wrap items-center gap-x-3 gap-y-1.5">
        <h2 id={heading} className="text-small font-semibold">
          Inherits from
        </h2>
        <InheritsChain chain={view.chain} own={own} set={items.length} preset={preset} />
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <CompareOverrides what={what} items={items} onInherit={onInherit} />
          {actions}
        </div>
      </div>
      {children}
    </section>
  );
}

/**
 * The preset actions of "Inherits from": one menu while the object names a preset, else the way to
 * name one. `children` are further items of the menu.
 */
export function PresetMenu({ named, onChange, onRemove, removeBlocked, children }: { named: boolean; onChange?: () => void; onRemove: () => void; /** Why it cannot be removed now. */ removeBlocked?: string | null; children?: React.ReactNode }) {
  if (!named) {
    return onChange ? (
      <Button type="button" variant="outline" size="sm" onClick={onChange}>
        Inherit from a preset…
      </Button>
    ) : null;
  }
  return (
    <DropdownMenu modal={false}>
      <DropdownMenuTrigger asChild>
        <Button type="button" variant="outline" size="sm">
          Preset <ChevronDownIcon />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="max-w-sm">
        {onChange && (
          <DropdownMenuItem onSelect={onChange}>
            <PencilIcon /> Change preset…
          </DropdownMenuItem>
        )}
        <DropdownMenuItem disabled={!!removeBlocked} onSelect={onRemove}>
          <XIcon /> <MenuText note={removeBlocked}>Remove preset…</MenuText>
        </DropdownMenuItem>
        {children}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** A menu item's words, with what it does or why it is off under them. */
export function MenuText({ note, children }: { note?: React.ReactNode; children: React.ReactNode }) {
  return (
    <span>
      {children}
      {note && <span className="block text-caption text-muted-foreground">{note}</span>}
    </span>
  );
}

/** Words for a preset parameter's values (the DNS presets' transports and address slots). */
const VALUE_WORDS: Record<string, string> = {
  dot: "DNS over TLS",
  doh: "DNS over HTTPS",
  v4a: "First IPv4 address",
  v4b: "Second IPv4 address",
  v6a: "First IPv6 address",
  v6b: "Second IPv6 address",
};

/** A preset parameter's label and help, where the schema's own words are a developer's. */
const PARAM_WORDS: Record<string, { label: string; help?: string }> = {
  transport: { label: "Transport", help: "How the service is asked: DNS over TLS (port 853) or DNS over HTTPS (port 443)." },
  address: { label: "Address", help: "Which of the service's resolver addresses." },
  profile: { label: "NextDNS profile ID", help: "The characters after dns.nextdns.io/ on your NextDNS setup page, such as abc123." },
  self_test: { label: "Self-test name", help: "A name on your NextDNS denylist, checked hourly: it catches the free plan's monthly limit, past which NextDNS answers without filtering." },
};

/** A schema's description without its code marks, as help. */
const plain = (s: string | undefined) => s?.replace(/`/g, "").replace(/\s+/g, " ").trim();

interface Param {
  key: string;
  schema: SchemaObject;
  choices: { value: string; label?: string }[];
  required: boolean;
  label: string;
  help?: string;
}

/** A preset's parameters, from its schema, in order. */
function paramsOf(schema: unknown): Param[] {
  if (!isPlain(schema)) return [];
  const root = schema as SchemaRoot;
  const obj = schema as SchemaObject;
  const required = new Set(obj.required ?? []);
  return Object.entries(obj.properties ?? {}).map(([key, p]) => {
    const s = deref(p, root);
    return { key, schema: s, choices: choicesOf(s, root), required: required.has(key), label: PARAM_WORDS[key]?.label ?? humanize(key), help: PARAM_WORDS[key]?.help ?? plain(s.description) };
  });
}

/** A parameter's values when it is a choice: an `enum`, or schemars' `oneOf` of documented `const`s. */
function choicesOf(s: SchemaObject, root: SchemaRoot): { value: string; label?: string }[] {
  const listed = (s.enum ?? []).filter((x): x is string => typeof x === "string").map((value) => ({ value }));
  if (listed.length > 0) return listed;
  return (s.oneOf ?? s.anyOf ?? []).flatMap((v) => {
    const d = deref(v, root);
    return typeof d.const === "string" ? [{ value: d.const, label: plain(d.description)?.replace(/\.$/, "") }] : [];
  });
}

/** What a parameter's value must look like, in words: a profile name, or the pattern its schema gives. */
const patternWords = (key: string, pattern: string) => (key === "profile" ? "letters and digits only, up to 32." : `not in the form ${pattern}.`);

/** A parameter's chosen value: set here, else its default, else its first choice. */
function currentChoice(value: unknown, fallback: unknown, first: string | undefined): string {
  if (typeof value === "string") return value;
  if (typeof fallback === "string") return fallback;
  return first ?? "";
}

/** Why parameters do not build, as far as their schema tells (a required one missing, a pattern not matched), or null. */
export function paramsProblem(schema: unknown, value: unknown): string | null {
  const v = isPlain(value) ? value : {};
  for (const p of paramsOf(schema)) {
    const x = v[p.key];
    if (p.required && (x === undefined || x === null || x === "")) return `${p.label} is needed.`;
    if (typeof x === "string" && x !== "" && p.schema.pattern && !new RegExp(p.schema.pattern).test(x)) return `${p.label}: ${patternWords(p.key, p.schema.pattern)}`;
  }
  return null;
}

/**
 * A preset's parameters (#12): a choice of two values as the app's radio group (`Choice`, as a
 * protocol or a strategy is chosen), of more as a select, text as a field, each with words for
 * people (the schema's are a developer's); a parameter of another kind falls back to the schema
 * form. A parameter left as its default is not written.
 */
export function PresetParams({ schema, value, onChange, idPrefix }: { schema: unknown; value: unknown; onChange: (params: Record<string, unknown>) => void; idPrefix: string }) {
  const params = paramsOf(schema);
  const v = isPlain(value) ? value : {};
  if (params.length === 0) return null;
  const set = (key: string, x: unknown) => {
    const next = { ...v };
    if (x === undefined || x === "") Reflect.deleteProperty(next, key);
    else next[key] = x;
    onChange(next);
  };
  const known = params.every((p) => p.choices.length > 0 || p.schema.type === "string" || (Array.isArray(p.schema.type) && p.schema.type.includes("string")));
  if (!known) return <SchemaForm schema={schema as SchemaRoot} root={schema as SchemaRoot} value={v} onChange={(x) => onChange(isPlain(x) ? x : {})} idPrefix={idPrefix} />;
  return (
    <div className="grid gap-3 sm:grid-cols-2" data-slot="preset-params">
      {params.map((p) => {
        const id = `${idPrefix}-${p.key}`;
        if (p.choices.length > 0) {
          const current = currentChoice(v[p.key], p.schema.default, p.choices[0]?.value);
          const choices = p.choices.map((o) => ({ value: o.value, label: VALUE_WORDS[o.value] ?? o.label ?? o.value }));
          const choose = (x: string | null) => set(p.key, x === null || x === p.schema.default ? undefined : x);
          if (choices.length <= 2) return <Choice key={p.key} legend={p.label} help={p.help} options={choices} value={current} onChange={choose} field={{ id, error: null }} />;
          return (
            <Field key={p.key} id={id} label={p.label} help={p.help} required={p.required}>
              {(control) => <IdSelect {...control} value={current} onChange={choose} options={choices} className="w-full sm:w-64" />}
            </Field>
          );
        }
        return (
          <Field key={p.key} id={id} label={p.label} help={p.help} required={p.required}>
            {(control) => <Input {...control} value={typeof v[p.key] === "string" ? (v[p.key] as string) : ""} onChange={(e) => set(p.key, e.target.value.trim() === "" ? undefined : e.target.value.trim())} autoComplete="off" spellCheck={false} className="max-w-xs font-mono" />}
          </Field>
        );
      })}
    </div>
  );
}

/** A preset to choose, as core lists it. */
export interface PresetInfo {
  id: string;
  title: string;
  /** What it is, in a sentence or two. */
  description: string;
  params_schema: unknown;
}

/** One setting whose inherited value a preset change can change: its path, label and how its value is said. */
export interface PresetField {
  path: string;
  label: string;
  say?: (v: unknown) => string;
}

function sayDefault(v: unknown): string {
  if (v === null || v === undefined || v === "") return "none";
  if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") return String(v);
  if (Array.isArray(v)) return v.length === 0 ? "none" : `${v.length} entries`;
  return JSON.stringify(v);
}

/** What a draft view changes against the current one, field by field: inherited values only (a value set here keeps its value). */
function changesOf(fields: PresetField[], now: ResolvedView | undefined, next: ResolvedView | undefined, isSet: (path: string) => boolean) {
  if (!next) return [];
  return fields.flatMap((f) => {
    const a = at(now?.inherited, f.path);
    const b = at(next.inherited, f.path);
    if (sameJson(a, b)) return [];
    const say = f.say ?? sayDefault;
    return [{ ...f, from: say(a), to: say(b), kept: isSet(f.path) }];
  });
}

/** The fields a draft changes, as a list; nothing to say when none changes. */
/** What removing the preset changes: core's preview failed, the changes, or core still being asked. */
function PreviewChanges({ error, ready, changes }: { error: unknown; ready: boolean; changes: ReturnType<typeof changesOf> }) {
  if (error) {
    return (
      <p role="alert" className="text-small text-critical-foreground">
        Core could not preview it: {errorMessage(error)}
      </p>
    );
  }
  if (ready) return <ChangeList changes={changes} empty="No value it inherits changes." />;
  return <output className="text-small text-muted-foreground">Asking core…</output>;
}

function ChangeList({ changes, empty }: { changes: ReturnType<typeof changesOf>; empty: string }) {
  if (changes.length === 0) return <p className="text-small text-muted-foreground">{empty}</p>;
  return (
    <ul className="space-y-0.5 text-small" data-slot="preset-changes">
      {changes.map((c) => (
        <li key={c.path}>
          <span className="font-medium">{c.label}</span>: {c.from} → {c.to}
          {c.kept && <span className="text-muted-foreground"> (overridden: it keeps its own value)</span>}
        </li>
      ))}
    </ul>
  );
}

/** Whether core's view of the draft is read and applies its preset. */
const previewed = (draft: ResolvedView | undefined): draft is ResolvedView => !!draft && !draft.preset_problem;

/**
 * What a preset choice changes, once core has previewed it: the parameters' problem, core's
 * refusal, the preview being read, or `children` (the changes).
 */
function DraftPreview({ problem, error, draft, children }: { problem: string | null; error: unknown; draft: ResolvedView | undefined; children: React.ReactNode }) {
  if (problem) return <p className="text-small text-muted-foreground">{problem}</p>;
  if (error)
    return (
      <p role="alert" className="text-small text-critical-foreground">
        Core could not preview it: {errorMessage(error)}
      </p>
    );
  if (!draft) return <output className="text-small text-muted-foreground">Asking core what it gives…</output>;
  if (draft.preset_problem)
    return (
      <p role="alert" className="text-small text-critical-foreground">
        Core cannot apply it: {draft.preset_problem}
      </p>
    );
  return <>{children}</>;
}

/**
 * Change preset… (#12): one of the presets with its parameters, previewed through core's draft
 * endpoint before anything is saved: which inherited values change, and what `extra` says about
 * the draft (a group's members). Choosing it puts the reference in the form; the save sends it.
 */
export function ChangePresetDialog({
  heading,
  description,
  presets,
  current,
  view,
  resolve,
  queryKey,
  fields,
  isSet,
  extra,
  applyLabel = "Use this preset",
  onApply,
  onClose,
}: {
  heading: string;
  description: React.ReactNode;
  presets: PresetInfo[];
  current: PresetRef | null;
  /** The view the draft is compared with (what the form inherits now). */
  view: ResolvedView | undefined;
  /** Core's view of the draft with this preset (its draft endpoint). */
  resolve: (preset: PresetRef) => Promise<ResolvedView>;
  queryKey: readonly unknown[];
  fields: PresetField[];
  isSet: (path: string) => boolean;
  extra?: (draft: ResolvedView | undefined, preset: PresetRef) => React.ReactNode;
  applyLabel?: string;
  onApply: (preset: PresetRef) => void;
  onClose: () => void;
}) {
  const [choice, setChoice] = React.useState<PresetRef>(current ?? { id: presets[0]?.id ?? "", params: {} });
  const info = presets.find((p) => p.id === choice.id);
  const problem = info ? paramsProblem(info.params_schema, choice.params) : null;
  const draft = useQuery({ queryKey: [...queryKey, choice], queryFn: () => resolve(choice), enabled: !!info && problem === null, retry: false });
  const view2 = draft.data;
  const changes = changesOf(fields, view, view2, isSet);
  const same = sameJson(choice, current);
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl" data-slot="change-preset">
        <DialogHeader>
          <DialogTitle>{heading}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <Choice
          legend="Preset"
          options={presets.map((p) => ({ value: p.id, label: presetText(p.title, p.id), help: p.description }))}
          value={choice.id}
          onChange={(id) => setChoice({ id, params: {} })}
          field={{ id: "change-preset-id", error: null }}
        />
        {info && <PresetParams schema={info.params_schema} value={choice.params} onChange={(params) => setChoice({ id: choice.id, params })} idPrefix="change-preset" />}
        <section aria-label="What changes" className="space-y-1.5 rounded-md border bg-muted/30 p-3">
          <h3 className="text-body font-medium">What changes</h3>
          <DraftPreview problem={problem} error={draft.error} draft={view2}>
            <ChangeList changes={changes} empty={same ? "This is the preset it has now." : "No inherited value changes."} />
            {view2 && extra?.(view2, choice)}
          </DraftPreview>
        </section>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button type="button" disabled={same || problem !== null || !previewed(view2)} onClick={() => onApply(choice)}>
            {applyLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/**
 * Remove preset (#12): what stops being inherited from it (each value it gives, and what Picket's
 * default puts in its place, from core's draft view without it), and what `extra` says (a group's
 * members go with it). Confirming takes the reference out of the form; the save sends that.
 */
export function RemovePresetDialog({
  title,
  view,
  resolve,
  queryKey,
  fields,
  isSet,
  extra,
  description,
  onApply,
  onClose,
}: {
  /** The preset in words. */
  title: string;
  view: ResolvedView | undefined;
  /** Core's view of the draft without a preset. */
  resolve: () => Promise<ResolvedView>;
  queryKey: readonly unknown[];
  fields: PresetField[];
  isSet: (path: string) => boolean;
  extra?: React.ReactNode;
  /** What removing it does, where the page keeps what the preset gave (a feed provider's source) instead of Picket's defaults. */
  description?: React.ReactNode;
  onApply: () => void;
  onClose: () => void;
}) {
  const draft = useQuery({ queryKey: [...queryKey, "without preset"], queryFn: resolve, retry: false });
  const changes = changesOf(fields, view, draft.data, isSet);
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-xl" data-slot="remove-preset">
        <DialogHeader>
          <DialogTitle>Remove the preset?</DialogTitle>
          <DialogDescription>
            {description ?? (
              <>
                {title} stops being inherited from the save on. Where nothing is overridden, Picket&apos;s defaults apply instead, and a later release&apos;s change to the preset no longer reaches it.
              </>
            )}
          </DialogDescription>
        </DialogHeader>
        <section aria-label="What stops being inherited" className="space-y-1.5">
          <h3 className="text-body font-medium">What stops being inherited</h3>
          <PreviewChanges error={draft.error} ready={!!draft.data} changes={changes} />
          {extra}
        </section>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            Keep the preset
          </Button>
          <Button type="button" variant="destructive" onClick={onApply}>
            Remove preset
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** The preset a view names, by its layer: title and id; null without one. */
export function presetOfView(view: Pick<ResolvedView, "chain"> | undefined): { title: string; id: string } | null {
  const l = presetLayer(view);
  return l ? { title: l.title || l.id || "", id: l.id || "" } : null;
}

/** A form's fields with live defaults, each set here (in `own`) or inherited (from `view`). */
export interface LiveFields<K extends string> {
  isSet: (k: K) => boolean;
  /** What the field inherits now (Inherit brings it back). */
  inherited: (k: K) => unknown;
  origin: (k: K) => Origin;
  /** The value in effect: set here, else inherited. */
  value: (k: K) => unknown;
  /** Sets the field here: an override, even when it equals what is inherited. */
  set: (k: K, v: unknown) => void;
  /** Takes the fields' overrides out: they inherit again. */
  reset: (...k: K[]) => void;
  /** Where the value comes from, for a `SettingField`; `say` words what Inherit brings back. */
  prov: (k: K, say: (v: unknown) => string) => Provenance;
  /** Where these fields' values come from, in words for a section's head. */
  tally: (keys: readonly K[]) => string | undefined;
  /** These fields that are overridden, for the comparison. */
  overridden: (fields: readonly { key: K; label: string; say: (v: unknown) => string }[]) => Overridden[];
}

/**
 * The fields of a form that keeps an entity's overrides as they are (`own`: only what is set
 * here, as typed) over what it inherits (#12): an upstream's endpoint, a group's strategy. A field
 * not in `own` shows what core's view says it inherits, and Inherit takes a field out of `own`.
 */
export function liveFields<K extends string>({ own, onChange, view, layers }: { own: Partial<Record<K, unknown>>; onChange: (own: Partial<Record<K, unknown>>) => void; view: ResolvedView | undefined; layers: Layers }): LiveFields<K> {
  const isSet = (k: K) => Object.hasOwn(own, k);
  const inherited = (k: K) => at(view?.inherited, k);
  const origin = (k: K) => originOf(view, k, layers.presetGives);
  const fields: LiveFields<K> = {
    isSet,
    inherited,
    origin,
    value: (k) => (isSet(k) ? own[k] : inherited(k)),
    set: (k, v) => onChange({ ...own, [k]: v }),
    reset: (...ks) => onChange(Object.fromEntries(Object.entries(own).filter(([x]) => !ks.includes(x as K))) as Partial<Record<K, unknown>>),
    prov: (k, say) => {
      const o = origin(k);
      if (isSet(k)) {
        const back = inherited(k);
        return { source: "override", inherited: back === undefined ? undefined : say(back), preset: o.source === "preset" ? o.preset : undefined };
      }
      return o.source === "preset" ? { source: "preset", preset: o.preset, id: o.id } : { source: "default" };
    },
    tally: (keys) => tallyWords(tallyOf(keys, (p) => isSet(p as K), (p) => origin(p as K))) || undefined,
    overridden: (list) => overriddenOf(list.map(({ key, label, say }) => ({ key, label, now: say(fields.value(key)), provenance: fields.prov(key, say) }))),
  };
  return fields;
}
