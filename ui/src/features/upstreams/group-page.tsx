// One upstream group (#11, #12; decision record 0220 "Upstreams and groups"). A group may name a
// group preset (Cloudflare, Quad9, NextDNS): the preset gives it members (upstreams the group owns,
// `<group>--<slot>`, built from the preset on every read) and its strategy; the group leaves members
// out by slot, adds upstreams of its own, and may set the strategy and the cache setting itself.
// A save sends the stored form: the managed fields, its own upstreams, the slots it leaves out and
// its overrides.
import * as React from "react";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { ArrowDownIcon, ArrowUpIcon, EyeOffIcon, PencilIcon, PlusIcon, XIcon } from "lucide-react";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { FormShell, useFormState } from "@/components/patterns/form-shell";
import { ImpactNote } from "@/components/patterns/impact";
import { useListFocus } from "@/components/patterns/list-focus";
import { PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { IdSelect } from "@/components/patterns/select";
import { overrideChanges, type Overridden } from "@/components/patterns/overrides";
import { InheritAction, ProvenanceTag, SettingField, liveState } from "@/components/patterns/setting-field";
import { ErrorState, LoadingState, QueryView } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { AttentionCallout } from "@/components/patterns/attention";
import { StaleEntity } from "@/api/errors";
import { qk, useDeleteEntity, useEntities, useEntity, useSaveEntity, useSettings } from "@/api/queries";
import type { LookupProviderDef, ProxyDef, ResolvedView, Settings, UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { GROUP_STRATEGY, UPSTREAM_PROTOCOL, label, options } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { endFollow, followEffects } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { GROUP_LAYERS, isPlain, mergeIntents, presetRefOf, sameJson, storedIntent, type PresetRef } from "@/features/lists/inherit";
import { ChangePresetDialog, InheritsPanel, PresetParams, RemovePresetDialog, liveFields, paramsProblem, presetOfView, type PresetField, type PresetInfo } from "@/features/lists/live";
import { joinBind } from "@/features/network/addresses";
import { Choice } from "@/features/network/choice";
import { IdField, idProblem, useNameAndId } from "@/features/network/id-field";
import { slugFromName } from "@/lib/ids";
import { MAX_ASKED_MEMBERS, consumersFrom, encryptedGroupProblem, groupTransport, groupUsers, isPlainUpstream, lookupGroupOf, lookupGroupProblem, resolverGroupOf, type GroupNamers } from "@/features/network/references";
import { UsedBy, useDelete } from "@/features/network/used-by";
import { MAX_PRESET_GROUP_ID, OWNED_SEP, getGroupResolved, resolveGroupDraft, useDraftView, useGroupPresets, useGroupResolved, usePresetMembers, type PresetMember } from "./data";
import { PresetLink, presetLayerLink } from "@/features/presets/preset-link";
import type { NewFromPresetSearch } from "@/features/presets/search";
import { ProxyPicker } from "@/features/proxies/proxy-picker";
import { UPSTREAMS_FOLLOW } from "./upstream-page";

export const groupFollowKey = (id: string) => `upstream-group:${id}`;

/** Core's built-in group: profiles start on it, and core refuses to delete it (config/system.rs). */
export const SYSTEM_GROUP = "cloudflare";

type Strategy = NonNullable<UpstreamGroupDef["strategy"]>;

/** The settings a group inherits (from Picket's defaults or its preset) and can set itself. */
type Live = "strategy" | "optimistic" | "proxy";

interface GroupValues {
  id: string;
  name: string;
  preset: PresetRef | null;
  /** The settings set here; the others inherit. `proxy`: a proxy's id, or null for an explicit direct route. */
  own: Partial<Record<Live, boolean | string | null>>;
  /** Its own upstreams, after the preset's members. */
  upstreams: string[];
  /** The preset's members it leaves out, by slot. */
  exclude: string[];
}

const LABELS = {
  id: "Id",
  name: "Name",
  preset: "Preset",
  strategy: "How an upstream is picked",
  upstreams: "Your own upstreams",
  exclude: "Members from the preset",
  optimistic: "Answer from an expired cache entry while refreshing it",
  proxy: "Route",
} satisfies Record<string, string>;

const START: GroupValues = { id: "", name: "", preset: null, own: {}, upstreams: [], exclude: [] };

/** The form's values from core's view of the saved group: what it stores is what is set here. */
function valuesOf(view: ResolvedView): GroupValues {
  const stored = isPlain(view.stored) ? view.stored : {};
  const own: GroupValues["own"] = {};
  if (typeof stored.strategy === "string") own.strategy = stored.strategy;
  if (typeof stored.optimistic === "boolean") own.optimistic = stored.optimistic;
  // Stored `null` is an explicit direct route; left out, the group inherits its route (#66).
  if (Object.hasOwn(stored, "proxy") && (typeof stored.proxy === "string" || stored.proxy === null)) own.proxy = stored.proxy;
  return {
    id: typeof stored.id === "string" ? stored.id : "",
    name: typeof stored.name === "string" ? stored.name : "",
    preset: presetRefOf(stored),
    own,
    upstreams: Array.isArray(stored.upstreams) ? stored.upstreams.map(String) : [],
    exclude: Array.isArray(stored.exclude) ? stored.exclude.map(String) : [],
  };
}

/** What a save sends: the managed fields, the settings set here, its own upstreams and the slots it leaves out (each only when it has some). */
function bodyOf(v: GroupValues): Record<string, unknown> {
  const body: Record<string, unknown> = { id: v.id, name: v.name.trim(), preset: v.preset, ...v.own };
  if (v.upstreams.length > 0) body.upstreams = v.upstreams;
  if (v.preset && v.exclude.length > 0) body.exclude = v.exclude;
  return body;
}

/** What a transport is called in a sentence. */
export const TRANSPORT_WORD = { encrypted: "Encrypted", plain: "Plain (not encrypted)", mixed: "Mixed", unknown: "Not known", empty: "No upstreams" } as const;

/** The group's upstreams as core will run them: the preset's members it keeps, then its own. */
function effectiveIds(v: GroupValues, members: PresetMember[]): string[] {
  return [...members.filter((m) => !m.excluded).map((m) => m.id), ...v.upstreams];
}

/** The upstreams known here, with the preset's members (a draft's are not served by core yet). */
function withMembers(all: UpstreamDef[] | undefined, members: PresetMember[]): UpstreamDef[] | undefined {
  if (!all) return undefined;
  const extra = members.filter((m) => m.def && !all.some((u) => u.id === m.id)).map((m) => ({ ...m.def, id: m.id }));
  return [...all, ...extra];
}

/** A new group's id: core's rule, `--` (only a group's members hold it), and room for its members' ids when it has a preset. */
function idError(id: string, hasPreset: boolean): string | null {
  const problem = idProblem(id);
  if (problem) return problem;
  if (id.includes(OWNED_SEP)) return "An id may not hold --: it is kept for the members of a group's preset.";
  return hasPreset && id.length > MAX_PRESET_GROUP_ID ? `A group with a preset has an id of at most ${MAX_PRESET_GROUP_ID} characters, so its members' ids fit.` : null;
}

function presetError(v: GroupValues, presets: PresetInfo[] | undefined): string | null {
  if (!v.preset || !presets) return null;
  const info = presets.find((p) => p.id === v.preset?.id);
  // An address can name any preset (`?preset=`).
  return info ? paramsProblem(info.params_schema, v.preset.params) : `This release has no preset ${v.preset.id}. Choose another, or none.`;
}

/** The group's upstreams: at least one (unless its preset's members are still being read), all of one kind, and only encrypted ones through a proxy. */
function upstreamsError(v: GroupValues, all: UpstreamDef[] | undefined, members: PresetMember[], proxy: unknown): string | null {
  const ids = effectiveIds(v, members);
  const known = withMembers(all, members);
  if (typeof proxy === "string" && known && ids.some((id) => isPlainUpstream(known.find((u) => u.id === id)))) {
    return "A group with a proxy takes encrypted upstreams only (DNS over TLS, DNS over HTTPS): the proxy could read and change plain answers. Remove the plain ones, or choose a direct route.";
  }
  if (ids.length === 0 && !(v.preset && members.length === 0)) return v.preset ? "Every member of the preset is left out: include one, or add an upstream of your own." : "A group needs at least one upstream.";
  if (known && groupTransport(ids, known) === "mixed") return "A group's upstreams are all encrypted (DNS over TLS, DNS over HTTPS) or all plain. Remove the ones of the other kind.";
  return null;
}

function validate(v: GroupValues, isNew: boolean, all: UpstreamDef[] | undefined, members: PresetMember[], presets: PresetInfo[] | undefined, proxy: unknown = v.own.proxy): Record<string, string> {
  // In the order the form shows them (the error summary lists them so).
  const found: Record<string, string | null> = {
    name: v.name.trim() === "" ? "Give the group a name: profiles and forward zones choose it by this." : null,
    id: isNew ? idError(v.id, !!v.preset) : null,
    preset: presetError(v, presets),
    upstreams: upstreamsError(v, all, members, proxy),
  };
  return Object.fromEntries(Object.entries(found).filter((e): e is [string, string] => e[1] !== null));
}

/**
 * The group's own upstreams in order, with moving and removing, and adding one that is not in it
 * yet. A group's member (`owner`) is never offered: it belongs to its group. After a move the focus
 * stays on the row's button; after a removal it goes to the next row's Remove, else the previous
 * one's, else the control that adds an upstream (`useListFocus`). What changed is announced once.
 */
/** "A", "A and B", "A, B and C". */
const andList = (items: string[]) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`);

export function Members({ value, onChange, all, strategy, control, kindOf, own }: { value: string[]; onChange: (v: string[]) => void; all: UpstreamDef[]; strategy: Strategy; control: { id: string; "aria-describedby"?: string }; /** The group's kind with the preset's members. */ kindOf?: ReturnType<typeof groupTransport>; /** They come after a preset's members. */ own?: boolean }) {
  const by = new Map(all.map((u) => [u.id ?? "", u]));
  const kind = kindOf ?? groupTransport(value, all);
  const [said, setSaid] = React.useState("");
  const focus = useListFocus(value, () => document.getElementById(control.id));
  const name = (id: string) => by.get(id)?.name || id;
  const move = (from: number, to: number) => {
    const next = [...value];
    const [x] = next.splice(from, 1);
    if (x === undefined) return;
    next.splice(to, 0, x);
    setSaid(`${escapeControl(name(x))} is now ${to + 1} of ${value.length}.`);
    onChange(next);
  };
  const remove = (id: string) => {
    setSaid(`${escapeControl(name(id))} is no longer in the group.`);
    onChange(value.filter((x) => x !== id));
  };
  return (
    <div className="space-y-2">
      {value.length > 0 && (
        <ol aria-label={`${own ? "Your own upstreams" : "Upstreams in this group"}${strategy === "failover" ? ", in the order they are tried" : ""}`} className="divide-y rounded-md border">
          {value.map((id, i) => {
            const u = by.get(id);
            return (
              <li key={id} {...focus.row(id)} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5 text-body">
                {strategy === "failover" && <span className="w-5 text-small tabular-nums text-muted-foreground">{i + 1}.</span>}
                <span className="min-w-0 flex-1">
                  <span className="font-medium">
                    <SafeText>{name(id)}</SafeText>
                  </span>{" "}
                  {u ? (
                    <span className="text-small text-muted-foreground">
                      {label(UPSTREAM_PROTOCOL, u.protocol)} · <Mono>{joinBind(u.ip ?? "", u.port ?? 0)}</Mono>
                    </span>
                  ) : (
                    <span className="text-small text-attention-foreground">no upstream has this id</span>
                  )}
                </span>
                <span className="flex items-center">
                  <Button type="button" variant="ghost" size="icon-sm" aria-label={`Move ${name(id)} up`} disabled={i === 0} data-list-action="up" onClick={() => move(i, i - 1)}>
                    <ArrowUpIcon />
                  </Button>
                  <Button type="button" variant="ghost" size="icon-sm" aria-label={`Move ${name(id)} down`} disabled={i === value.length - 1} data-list-action="down" onClick={() => move(i, i + 1)}>
                    <ArrowDownIcon />
                  </Button>
                  <Button type="button" variant="ghost" size="icon-sm" aria-label={`Remove ${name(id)} from the group`} data-list-action="remove" onClick={() => remove(id)}>
                    <XIcon />
                  </Button>
                </span>
              </li>
            );
          })}
        </ol>
      )}
      <p role="status" className="sr-only">
        {said}
      </p>
      <IdSelect
        {...control}
        className="w-full max-w-md"
        value={null}
        nullable
        noneLabel="Add an upstream…"
        onChange={(id) => id && onChange([...value, id])}
        options={all
          .filter((u) => !value.includes(u.id ?? "") && !u.owner)
          .map((u) => {
            const other = (kind === "encrypted" && isPlainUpstream(u)) || (kind === "plain" && !isPlainUpstream(u));
            return { value: u.id ?? "", label: `${u.name || u.id} (${label(UPSTREAM_PROTOCOL, u.protocol)}${other ? `; this group is ${kind}` : ""})`, disabled: other };
          })}
      />
    </div>
  );
}

/** One member a preset gives the group, read-only: its slot, address, protocol and TLS name, and Leave out / Include. */
function PresetMemberRow({ m, linked, onToggle }: { m: PresetMember; linked: boolean; onToggle: () => void }) {
  const u = m.def;
  const name = u?.name || m.id;
  return (
    <li className={m.excluded ? "flex flex-wrap items-center gap-x-3 gap-y-1 bg-muted/40 px-3 py-1.5 text-body" : "flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5 text-body"} data-slot="preset-member" data-excluded={m.excluded ? "" : undefined}>
      <Mono className="w-16 text-small text-muted-foreground">{m.slot}</Mono>
      <span className={m.excluded ? "min-w-0 flex-1 text-muted-foreground line-through" : "min-w-0 flex-1"}>
        {linked && !m.excluded ? (
          <Link to="/upstreams/$upstreamId" params={{ upstreamId: m.id }} className="font-medium underline-offset-2 hover:underline">
            <SafeText>{name}</SafeText>
          </Link>
        ) : (
          <span className="font-medium">
            <SafeText>{name}</SafeText>
          </span>
        )}{" "}
        {u ? (
          <span className="text-small text-muted-foreground">
            · {label(UPSTREAM_PROTOCOL, u.protocol)} · <Mono>{joinBind(u.ip ?? "", u.port ?? 0)}</Mono>
            {u.tls_host ? (
              <>
                {" "}
                · <Mono>{u.tls_host}</Mono>
              </>
            ) : null}
          </span>
        ) : (
          <span className="text-small text-muted-foreground">· reading what it is…</span>
        )}
      </span>
      {m.excluded && <span className="text-caption font-medium text-muted-foreground">Left out</span>}
      <Button type="button" variant="outline" size="sm" onClick={onToggle} aria-label={`${m.excluded ? "Include" : "Leave out"} ${name}`}>
        {m.excluded ? (
          <>
            <PlusIcon /> Include
          </>
        ) : (
          <>
            <EyeOffIcon /> Leave out
          </>
        )}
      </Button>
    </li>
  );
}

/** "4 of 5 asked · 1 left out": how many of a preset's members the group asks; nothing without members. */
function membersTally(total: number, left: number): string | undefined {
  if (total === 0) return undefined;
  const out = left > 0 ? ` · ${left} left out` : "";
  return `${total - left} of ${total} asked${out}`;
}

/** The members a preset gives the group, in the preset's order, each with Leave out / Include (`exclude`). */
function PresetMembers({ members, reading, problem, error, onRetry, presetTitle, presetId, linked, onToggle, field }: { members: PresetMember[]; reading: boolean; problem: string | null; error: unknown; onRetry: () => void; presetTitle: string; presetId: string; linked: boolean; onToggle: (slot: string) => void; field: { id: string; error: string | null } }) {
  const left = members.filter((m) => m.excluded).length;
  return (
    <FormSection
      title="Members from the preset"
      tally={membersTally(members.length, left)}
      description={
        <>
          The upstreams this group gets from <PresetLink kind="group" title={presetTitle} id={presetId} />, in the preset&apos;s order. Picket builds them on every read, so a release that changes the service&apos;s addresses changes them with no save here. They take no settings of their own; leave one out to stop asking it.
        </>
      }
      errors={field.error ? 1 : 0}
    >
      {problem ? (
        <p role="alert" className="text-small text-critical-foreground">
          Core cannot build the preset: {problem}
        </p>
      ) : null}
      {error ? <ErrorState error={error} onRetry={onRetry} /> : null}
      {!problem && !error && members.length === 0 && <p className="text-small text-muted-foreground">{reading ? "Asking core which members the preset gives…" : "The preset gives no members."}</p>}
      {!problem && members.length > 0 && (
        <ol aria-label="Members from the preset" className="divide-y rounded-md border" id={field.id} tabIndex={-1}>
          {members.map((m) => (
            <PresetMemberRow key={m.id} m={m} linked={linked} onToggle={() => onToggle(m.slot)} />
          ))}
        </ol>
      )}
      {field.error && (
        <p role="alert" className="text-small text-critical-foreground">
          {field.error}
        </p>
      )}
    </FormSection>
  );
}

/** What names upstream groups besides profiles and forward zones (#11): core's resolver, the cross-check, `dns` lookup providers. */
function useNamers(): { namers: GroupNamers; queries: { data: unknown; error: unknown }[] } {
  const settings = useSettings();
  const providers = useEntities("lookup-providers");
  return { namers: { settings: settings.data?.settings, lookupProviders: providers.data }, queries: [settings, providers] };
}

/**
 * Why a consumer that is not a profile would refuse the group's upstreams (#11, #72): core's
 * resolver, the cross-check and the DNSSEC audit take 1 to 8 DNS over TLS or DNS over HTTPS
 * upstreams, a `dns` lookup provider 1 to 8 of one kind. Core refuses the group's save while any
 * of them would.
 */
export function consumerRefusals(id: string, ids: string[], upstreams: UpstreamDef[], settings: Settings | undefined, providers: LookupProviderDef[] | undefined): string[] {
  const out: string[] = [];
  const core = encryptedGroupProblem(ids, upstreams);
  if (core && resolverGroupOf(settings) === id) out.push(`core's resolver uses this group, and ${core}`);
  if (core && settings?.crosscheck?.group === id) out.push(`the cross-check uses this group, and ${core}`);
  if (core && settings?.dnssec?.group === id) out.push(`the DNSSEC audit uses this group, and ${core}`);
  const lookup = lookupGroupProblem(ids, upstreams);
  const asking = (providers ?? []).filter((p) => lookupGroupOf(p) === id);
  if (lookup && asking.length > 0) out.push(`${asking.length === 1 ? "the lookup provider" : "the lookup providers"} ${asking.map((p) => p.name || p.id).join(", ")} ${asking.length === 1 ? "sends its" : "send their"} verdict queries to this group, and ${lookup}`);
  return out;
}

function Impact({ saved, namers, namersKnown }: { saved: UpstreamGroupDef | undefined; namers: GroupNamers; /** The settings and the lookup providers are read. */ namersKnown: boolean }) {
  const profiles = useEntities("profiles");
  const zones = useEntities("forward-zones");
  if (!saved) return <ImpactNote title="What uses this group" lines={["A new group resolves nothing until a profile, a forward zone, core's resolver, the cross-check, the DNSSEC audit or a lookup provider chooses it."]} />;
  // Never "nothing uses it" while a part of what could is unread.
  if (!profiles.data || !zones.data || !namersKnown) return <ImpactNote title="What uses this group" lines={[]} unknown="What uses this group (profiles, forward zones, core's resolver, the cross-check, the DNSSEC audit, lookup providers) is not known yet." />;
  const users = groupUsers(saved.id ?? "", profiles.data, zones.data, namers);
  const p = users.filter((c) => c.kind === "Profile");
  const z = users.filter((c) => c.kind === "Forward zone");
  const settings = users.filter((c) => c.kind === "Setting");
  const lookups = users.filter((c) => c.kind === "Lookup provider");
  return (
    <ImpactNote
      title="What uses this group"
      lines={[
        users.length === 0 && "Nothing uses it, so a change reaches no device and no lookup.",
        p.length > 0 && `Devices on ${p.length === 1 ? "the profile" : `${p.length} profiles:`} ${p.map((c) => c.label).join(", ")} get their answers through it.`,
        z.length > 0 && `${countLead(z.length, "The forward zone", "forward zones:")} ${z.map((c) => c.label).join(", ")} ${z.length === 1 ? "sends its" : "send their"} names to it.`,
        (p.length > 0 || z.length > 0) && "Edges use the change once they apply it; an offline edge follows when it reconnects. Answers cached from this group are fetched again when its upstreams change.",
        settings.length > 0 && `${andList(settings.map((c) => c.label))} ${settings.length === 1 ? "uses" : "use"} the changed upstreams on core as soon as the group is saved.`,
        lookups.length > 0 && `${countLead(lookups.length, "The lookup provider", "lookup providers:")} ${lookups.map((c) => c.label).join(", ")} ${lookups.length === 1 ? "asks" : "ask"} the changed upstreams once core and the edges have the change, as after a save of the provider (its self-test runs on core; cached verdicts are kept).`,
      ]}
    />
  );
}

/** What the order of a group's own upstreams means, under their list. */
const membersHelp = (strategy: Strategy, preset: boolean) =>
  `${preset ? "Asked after the preset's members. " : ""}${strategy === "failover" ? "Tried from the top: the first one that answers gets the queries." : "With Fastest their order does not matter."} All encrypted or all plain.`;

const TRANSPORT_NOTE: Partial<Record<ReturnType<typeof groupTransport>, string>> = {
  plain: "Plain group: queries leave the edge unencrypted, and a device's DNSSEC request is passed on as the device sent it.",
  encrypted: "Encrypted group: queries leave the edge encrypted, and the edge always asks for DNSSEC records.",
};

/** What the group's upstreams being plain or encrypted means for the edges, once that is known. */
function TransportNote({ ids, all }: { ids: string[]; all: UpstreamDef[] | undefined }) {
  const note = all && ids.length > 0 ? TRANSPORT_NOTE[groupTransport(ids, all)] : undefined;
  return note ? <p className="text-small text-muted-foreground">{note}</p> : null;
}

/** Core's refusal, said before a save, of upstreams something that uses the group would not take (#11). */
function RefusalsNote({ refusals }: { refusals: string[] }) {
  if (refusals.length === 0) return null;
  return (
    <AttentionCallout
      item={{
        tone: "critical",
        title: "Core refuses these upstreams for what uses this group",
        effect: `${refusals.map((r) => r.replace(/^./, (c) => c.toUpperCase())).join(". ")}. Change those first, or keep this group to at most ${MAX_ASKED_MEMBERS} upstreams of the kind they take.`,
      }}
    />
  );
}

/** The words of the group's form: editing a saved group, making a new one, or making one where it is needed. */
const formWords = (saved: UpstreamGroupDef | undefined, inPlace: boolean) =>
  saved ? { label: "Edit upstream group", save: "Save upstream group" } : { label: "New upstream group", save: inPlace ? "Create and choose" : "Create upstream group" };

/** The save bar's other action: Delete for a saved group (none for the built-in one), Cancel for a new one made in place. */
function GroupFormActions({ saved, system, del, onCancel }: { saved?: UpstreamGroupDef; system: boolean; del: React.ReactNode; onCancel?: () => void }) {
  if (saved) return system ? <span className="text-small text-muted-foreground">Built in: it can be changed, not deleted.</span> : del;
  return onCancel ? (
    <Button type="button" variant="outline" onClick={onCancel}>
      Cancel
    </Button>
  ) : null;
}

/** The fields a group preset change can change, for its preview. */
const PRESET_FIELDS: PresetField[] = [
  { path: "strategy", label: LABELS.strategy, say: (v) => label(GROUP_STRATEGY, typeof v === "string" ? v : "") },
  { path: "optimistic", label: LABELS.optimistic, say: (v) => (v ? "on" : "off") },
];

/** "Start from": a group preset with its parameters, or none (the admin's own upstreams). For a new group. */
function StartFrom({ presets, value, onChange, field }: { presets: PresetInfo[]; value: PresetRef | null; onChange: (p: PresetRef | null) => void; field: { id: string; error: string | null } }) {
  const info = presets.find((p) => p.id === value?.id);
  return (
    <FormSection title="Start from" description="A preset gives the group its upstreams and settings, and the group follows the preset's later changes. You can still leave members out, add upstreams of your own, and set any setting yourself." errors={field.error ? 1 : 0}>
      <Choice
        legend="Start from"
        options={[...presets.map((p) => ({ value: p.id, label: `${p.title} (${p.id})`, help: p.description })), { value: "", label: "Start empty", help: "Choose your own upstreams, from those under Upstreams." }]}
        value={value?.id ?? ""}
        onChange={(id) => onChange(id ? { id, params: {} } : null)}
        field={{ id: `${field.id}-choice`, error: null }}
      />
      {info && value && <PresetParams schema={info.params_schema} value={value.params} onChange={(params) => onChange({ id: value.id, params })} idPrefix="group-preset" />}
      {field.error && (
        <p role="alert" id={field.id} className="text-small text-critical-foreground">
          {field.error}
        </p>
      )}
    </FormSection>
  );
}

/** The name a group from a preset suggests: the preset's title, with the NextDNS profile. */
function suggestedName(presets: PresetInfo[] | undefined, p: PresetRef | null): string {
  const title = presets?.find((x) => x.id === p?.id)?.title ?? "";
  const profile = isPlain(p?.params) && typeof p.params.profile === "string" ? p.params.profile : "";
  return profile ? `${title} ${profile}` : title;
}

/** Under the change-preset preview: how many members the group has now, and how many the preset gives. */
function membersChange(kept: number, excluding: boolean) {
  return (draft: ResolvedView | undefined) => {
    const ids = (draft?.effective as { members?: string[] } | undefined)?.members ?? [];
    return (
      <p className="text-small" data-slot="preset-members-change">
        Members: {kept} now → {ids.length} from this preset{excluding ? " (the members left out now are included again)" : ""}.
      </p>
    );
  };
}

/** What becomes of the group's own upstreams when its preset goes. */
function ownUpstreamsWords(n: number): string {
  if (n === 0) return " The group has no upstreams of its own, so add one before saving.";
  const stay = n === 1 ? "upstream stays" : `${n} upstreams stay`;
  return ` Its own ${stay}.`;
}

/** Change preset… and Remove preset on a saved group's "Inherits from". */
function PresetActions({ presets, v, view, source, members, onPreset, isSet }: { presets: PresetInfo[]; v: GroupValues; view: ResolvedView; source: ResolvedView | undefined; members: PresetMember[]; onPreset: (p: PresetRef | null) => void; isSet: (k: string) => boolean }) {
  const [open, setOpen] = React.useState<"change" | "remove" | null>(null);
  const current = presetOfView(source);
  const kept = members.filter((m) => !m.excluded);
  return (
    <>
      <Button type="button" variant="outline" size="sm" onClick={() => setOpen("change")}>
        <PencilIcon /> {v.preset ? "Change preset…" : "Inherit from a preset…"}
      </Button>
      {v.preset && (
        <Button type="button" variant="outline" size="sm" onClick={() => setOpen("remove")}>
          <XIcon /> Remove preset
        </Button>
      )}
      {open === "change" && (
        <ChangePresetDialog
          heading={v.preset ? "Change preset" : "Inherit from a preset"}
          description="The group takes the preset's members and follows its settings where nothing is overridden. Nothing is saved until you save the group."
          presets={presets}
          current={v.preset}
          view={source ?? view}
          resolve={(preset) => resolveGroupDraft({ ...bodyOf({ ...v, exclude: [] }), preset })}
          queryKey={["upstream-group-draft", "change", v.id]}
          fields={PRESET_FIELDS}
          isSet={isSet}
          extra={membersChange(kept.length, v.exclude.length > 0)}
          onApply={(p) => {
            onPreset(p);
            setOpen(null);
          }}
          onClose={() => setOpen(null)}
        />
      )}
      {open === "remove" && (
        <RemovePresetDialog
          title={current ? `Preset ${current.title} (${current.id})` : "The preset"}
          view={source ?? view}
          resolve={() => resolveGroupDraft({ ...bodyOf({ ...v, exclude: [] }), preset: null })}
          queryKey={["upstream-group-draft", "remove", v.id]}
          fields={PRESET_FIELDS}
          isSet={isSet}
          extra={
            <p className="text-small font-medium text-critical-foreground" data-slot="members-go">
              {kept.length === 1 ? "Its 1 member from the preset goes with it" : `Its ${kept.length} members from the preset go with it`}
              {kept.length > 0 ? `: ${kept.map((m) => m.def?.name || m.id).join(", ")}.` : "."}
              {ownUpstreamsWords(v.upstreams.length)}
            </p>
          }
          onApply={() => {
            onPreset(null);
            setOpen(null);
          }}
          onClose={() => setOpen(null)}
        />
      )}
    </>
  );
}

type SaveGroup = (args: { id?: string; body: Record<string, unknown>; check?: () => Promise<void> }) => Promise<{ entity?: unknown }>;

/** Creates a group from its stored form; what core made of it (its members built), or what was sent. */
async function createGroup(send: SaveGroup, body: Record<string, unknown>): Promise<UpstreamGroupDef> {
  const outcome = await send({ body });
  return (outcome.entity as UpstreamGroupDef | null | undefined) ?? body;
}

/**
 * Saves a saved group's stored form (#12): core's stored intent is what the save checks, and
 * "Save mine over it" (`overwrite`) merges the draft's fields into what core holds now.
 */
async function updateGroup(send: SaveGroup, id: string, body: Record<string, unknown>, base: ResolvedView | undefined, overwrite: boolean): Promise<UpstreamGroupDef> {
  let against = base;
  let sent = body;
  if (overwrite) {
    const current = await getGroupResolved(id);
    sent = mergeIntents(storedIntent(against?.stored, GROUP_LAYERS), body, storedIntent(current.stored, GROUP_LAYERS), GROUP_LAYERS);
    against = current;
  }
  const check = async () => {
    const now = await getGroupResolved(id);
    if (!sameJson(storedIntent(now.stored, GROUP_LAYERS), storedIntent(against?.stored, GROUP_LAYERS))) throw new StaleEntity(now.effective);
  };
  await send({ id, body: sent, check });
  return body;
}

/** `list` with `item` taken out if it is in it, put in at the end if not. */
const toggled = (list: string[], item: string) => (list.includes(item) ? list.filter((x) => x !== item) : [...list, item]);

/** The own-upstreams section's tally beside a preset's members: how many the group adds. */
function ownTally(v: GroupValues): string | undefined {
  if (!v.preset) return undefined;
  return v.upstreams.length === 0 ? "none" : `${v.upstreams.length} added`;
}

/** Delete for a saved group: what uses it, what goes with it, and the built-in group refused; followed to the edges. */
function useGroupDelete(saved: UpstreamGroupDef | undefined, hasPreset: boolean, { namers, queries }: ReturnType<typeof useNamers>, onDeleted: () => void) {
  const profiles = useEntities("profiles");
  const zones = useEntities("forward-zones");
  const edges = useEdgeStatuses();
  const remove = useDeleteEntity("upstream-groups");
  const qc = useQueryClient();
  const id = saved?.id ?? "";
  const name = saved?.name || id;
  return useDelete({
    what: "upstream group",
    name,
    consumers: consumersFrom([profiles, zones, ...queries], () => groupUsers(id, profiles.data ?? [], zones.data ?? [], namers)),
    effect: hasPreset ? "Its members from the preset go with it; its own upstreams stay, only no longer asked through this group." : "Its upstreams stay; they are only no longer asked through this group.",
    none: "Nothing uses it, so nothing changes for any device or lookup.",
    fixed: id === SYSTEM_GROUP ? "built in" : undefined,
    run: () => {
      const follow = followConfigChange(UPSTREAMS_FOLLOW, `Upstream group ${name} deleted`, edges);
      return remove.mutateAsync(id).then(
        async (outcome) => {
          followEffects(UPSTREAMS_FOLLOW, outcome.effects, follow);
          // Its preset's members went with it.
          await qc.invalidateQueries({ queryKey: qk.config("upstreams") });
          return outcome;
        },
        (e: unknown) => {
          endFollow(UPSTREAMS_FOLLOW, follow);
          throw e;
        },
      );
    },
    onDeleted,
  });
}

/** A saved group's "Inherits from": the chain, what is set here, the preset's actions, and what a save does to the preset. */
function GroupInherits({ v, view, source, items, onInherit, children }: { items: Overridden[]; onInherit: (keys: string[]) => void; v: GroupValues; view: ResolvedView; source: ResolvedView | undefined; children: React.ReactNode }) {
  const problem = source?.preset_problem;
  return (
    <InheritsPanel
      view={source ?? view}
      own="This group"
      what="group"
      items={items}
      onInherit={onInherit}
      preset={presetLayerLink("group")}
      problem={
        problem ? (
          <p role="alert" className="text-small text-critical-foreground">
            Core cannot apply the preset {v.preset?.id}: {problem}. Change its parameters or remove it.
          </p>
        ) : null
      }
    >
      {children}
      {!sameJson(v.preset, presetRefOf(view.stored)) && (
        <span className="text-small text-muted-foreground" data-slot="preset-note">
          {v.preset ? "Saving makes the group inherit from this preset: its members and every setting not overridden follow it." : "Saving removes the preset and its members: where nothing is overridden, Picket's defaults apply."}
        </span>
      )}
    </InheritsPanel>
  );
}

/**
 * An upstream group's form: on its page (`saved`, with core's view of it), on the new group page,
 * and in the group picker for a group made where it is needed (`onCancel`: the picker's dialog
 * closes; `onSaved` gets the new group's id; `compact` keeps to what making one needs; `suggest`
 * is the preset it starts on).
 */
export function GroupForm(props: React.ComponentProps<typeof GroupFormBody>) {
  const presets = useGroupPresets();
  // A group made from a suggested preset starts with the preset's name.
  if (props.suggest && presets.isPending) return <LoadingState rows={4} />;
  return <GroupFormBody {...props} />;
}

function GroupFormBody({
  saved,
  view,
  onSaved,
  onDeleted,
  onCancel,
  compact,
  suggest,
}: {
  saved?: UpstreamGroupDef;
  view?: ResolvedView;
  onSaved: (id: string, group: UpstreamGroupDef) => void;
  onDeleted?: () => void;
  onCancel?: () => void;
  compact?: boolean;
  suggest?: string | null;
}) {
  const qc = useQueryClient();
  const upstreams = useEntities("upstreams");
  const presets = useGroupPresets();
  const { namers, queries } = useNamers();
  const edges = useEdgeStatuses();
  const save = useSaveEntity("upstream-groups");
  const guard = usePageDraftGuard();
  const start = React.useMemo(() => {
    if (view) return valuesOf(view);
    const preset = suggest ? { id: suggest, params: {} } : null;
    const name = suggestedName(presets.data, preset);
    return { ...START, preset, name, id: slugFromName(name) };
  }, [view, suggest, presets.data]);
  // What the draft inherits: core's view of the saved group, or of the draft while it names
  // another preset (or is new).
  const [preset, setPreset] = React.useState<PresetRef | null>(start.preset);
  const changed = !saved || !sameJson(preset, presetRefOf(view?.stored));
  const draft = useDraftView("group", changed ? { id: "draft", name: "draft", preset } : null);
  const draftView = draft.data && sameJson(presetRefOf(draft.data.stored), preset) ? draft.data : undefined;
  const source = changed ? draftView : view;
  const all = upstreams.data;
  const membersRef = React.useRef<PresetMember[]>([]);
  const form = useFormState<GroupValues, ResolvedView | undefined>({
    initial: start,
    source: view,
    validate: (v) => validate(v, !saved, all, membersRef.current, presets.data),
    save: async (v, { overwrite, base }) => {
      const body = bodyOf(v);
      const key = groupFollowKey(v.id);
      const follow = followConfigChange(key, saved ? "Upstream group saved" : "Upstream group created", edges);
      const send: SaveGroup = (args) =>
        save.mutateAsync(args).then((outcome) => {
          followEffects(key, outcome.effects, follow);
          return outcome;
        });
      let entity: UpstreamGroupDef;
      try {
        entity = saved ? await updateGroup(send, v.id, body, base ?? view, overwrite) : await createGroup(send, body);
      } catch (e) {
        endFollow(key, follow);
        throw e;
      }
      // The group's members are upstreams too: they come and go with its preset and `exclude`.
      await qc.invalidateQueries({ queryKey: qk.config("upstreams") });
      guard.allowNext();
      onSaved(v.id, entity);
    },
  });
  const v = form.values;
  if (!sameJson(v.preset, preset)) setPreset(v.preset);
  const { members, reading, problem, error: membersError, retry } = usePresetMembers({ id: saved?.id ?? "draft", preset: v.preset, exclude: v.exclude });
  React.useLayoutEffect(() => {
    membersRef.current = members;
  });
  const names = useNameAndId((k, x) => form.set(k, x));
  const live = liveFields<Live>({ own: v.own, onChange: (own) => form.set("own", own as GroupValues["own"]), view: source, layers: GROUP_LAYERS });
  const strategy = (live.value("strategy") as Strategy | undefined) ?? "fastest";
  const optimistic = (live.value("optimistic") as boolean | undefined) ?? true;
  const proxyId = (live.value("proxy") as string | null | undefined) ?? null;
  const proxies = useEntities("proxies");
  const proxyDef = proxies.data?.find((p) => p.id === proxyId);
  const system = saved?.id === SYSTEM_GROUP;
  const del = useGroupDelete(saved, !!presetRefOf(view?.stored), { namers, queries }, () => {
    guard.allowNext();
    onDeleted?.();
  });
  const ids = effectiveIds(v, members);
  const known = withMembers(all, members);
  const refusals = saved && known ? consumerRefusals(saved.id ?? "", ids, known, namers.settings, namers.lookupProviders) : [];
  const words = formWords(saved, !!onCancel);
  const presetName = presetOfView(source);
  const setPresetIn = (p: PresetRef | null) => {
    form.set("preset", p);
    // Slots are the preset's: another preset's, or none, leaves nothing out.
    if (v.exclude.length > 0) form.set("exclude", []);
    // A name that is still the one the previous preset suggested follows the new one.
    if (!saved && (v.name === "" || v.name === suggestedName(presets.data, v.preset))) names.setName(suggestedName(presets.data, p));
  };
  const strategyProv = live.prov("strategy", (x) => label(GROUP_STRATEGY, typeof x === "string" ? x : ""));
  const showOwn = !compact || !v.preset;
  const overridden = live.overridden([
    { key: "strategy", label: LABELS.strategy, say: (x) => label(GROUP_STRATEGY, typeof x === "string" ? x : "") },
    { key: "proxy", label: LABELS.proxy, say: (x) => (typeof x === "string" ? `through ${proxies.data?.find((p) => p.id === x)?.name ?? x}` : "directly") },
    { key: "optimistic", label: LABELS.optimistic, say: (x) => (x ? "on" : "off") },
  ]);
  return (
    <>
      {saved && view && (
        <GroupInherits v={v} view={view} source={source} items={overridden} onInherit={(keys) => live.reset(...(keys as Live[]))}>
          {presets.data && <PresetActions presets={presets.data} v={v} view={view} source={source} members={members} onPreset={setPresetIn} isSet={(k) => live.isSet(k as Live)} />}
        </GroupInherits>
      )}
      <FormShell form={form} label={words.label} labels={LABELS} saveLabel={words.save} guard={guard} actions={<GroupFormActions saved={saved} system={system} del={del.button} onCancel={onCancel} />} changes={overrideChanges(new Map(Object.entries(start.own)), new Map(Object.entries(v.own)))}>
        {!saved && presets.data && <StartFrom presets={presets.data} value={v.preset} onChange={setPresetIn} field={form.field("preset")} />}
        <FormSection title="Basics">
          <Field label="Name" required help="How profiles, forward zones and lookup providers list the group." {...form.field("name")}>
            {(control) => <Input {...control} value={v.name} onChange={(e) => (saved ? form.set("name", e.target.value) : names.setName(e.target.value))} autoComplete="off" className="max-w-md" />}
          </Field>
          {!saved && <IdField value={v.id} onChange={names.setId} field={form.field("id")} />}
        </FormSection>
        {v.preset && (
          <PresetMembers
            members={members}
            reading={reading}
            problem={problem}
            error={membersError}
            onRetry={retry}
            presetTitle={presetName?.title ?? presets.data?.find((p) => p.id === v.preset?.id)?.title ?? v.preset.id}
            presetId={presetName?.id ?? v.preset.id}
            linked={!!saved && sameJson(v.preset, presetRefOf(view?.stored))}
            onToggle={(slot) => form.set("exclude", toggled(v.exclude, slot))}
            field={v.upstreams.length === 0 ? form.field("upstreams") : { id: "preset-members", error: null }}
          />
        )}
        {showOwn && (
          <FormSection title={v.preset ? "Your own upstreams" : "Upstreams"} tally={ownTally(v)}>
            <Field label={v.preset ? "Your own upstreams" : "Upstreams"} required={!v.preset} help={membersHelp(strategy, !!v.preset)} {...(v.preset && v.upstreams.length === 0 ? { id: "own-upstreams", error: null } : form.field("upstreams"))} after={<TransportNote ids={ids} all={known} />}>
              {(control) => (all ? <Members value={v.upstreams} onChange={(x) => form.set("upstreams", x)} all={all} strategy={strategy} control={control} kindOf={known ? groupTransport(ids, known) : undefined} own={!!v.preset} /> : <p className="text-small text-muted-foreground">Reading the upstreams…</p>)}
            </Field>
            <RefusalsNote refusals={refusals} />
          </FormSection>
        )}
        {!compact && (
          <FormSection title="How it picks" tally={live.tally(["strategy"])}>
            <Choice
              legend="How an upstream is picked"
              options={options(GROUP_STRATEGY).map((o) => ({ value: o.value as Strategy, label: o.label, help: o.help }))}
              value={strategy}
              onChange={(s) => live.set("strategy", s)}
              field={form.field("strategy")}
              live={liveState(true, strategyProv)}
              source={<ProvenanceTag provenance={strategyProv} />}
              after={<InheritAction label={LABELS.strategy} provenance={strategyProv} onReset={() => live.reset("strategy")} />}
            />
          </FormSection>
        )}
        {!compact && (
          <FormSection title="Route" tally={live.tally(["proxy"])}>
            <SettingField
              label={LABELS.proxy}
              help="How every consumer of the group reaches its upstreams: directly, or through a saved proxy, to each upstream's own address with its own certificate check. Edges forwarding queries, core's resolver, the cross-check, the DNSSEC audit and DNS lookup providers all follow it."
              provenance={live.prov("proxy", (x) => (typeof x === "string" ? x : "Direct"))}
              onReset={() => live.reset("proxy")}
              {...form.field("proxy")}
            >
              {(control) => (
                <ProxyPicker
                  {...control}
                  value={proxyId}
                  onChange={(p) => live.set("proxy", p)}
                  purpose="Use a saved proxy for this group's upstreams, or connect directly. The proxy never vouches for an upstream: each keeps its own certificate check."
                />
              )}
            </SettingField>
            <RouteNotes proxy={proxyDef} ids={ids} known={known} />
          </FormSection>
        )}
        {!compact && (
          <FormSection title="Advanced" advanced inherits tally={live.tally(["optimistic"])} notes={live.isSet("optimistic") ? [{ label: LABELS.optimistic, value: optimistic ? "on" : "off" }] : []}>
            <SettingField
              label={LABELS.optimistic}
              help="A name asked again just after its cached answer expired gets that answer at once while the edge fetches a fresh one. Off: the device waits for the upstream."
              provenance={live.prov("optimistic", (d) => (d ? "on" : "off"))}
              onReset={() => live.reset("optimistic")}
              {...form.field("optimistic")}
            >
              {(control) => (
                <span className="flex items-center gap-2 text-body">
                  <Checkbox {...control} checked={optimistic} onCheckedChange={(c) => live.set("optimistic", c === true)} />
                  <span aria-hidden>{optimistic ? "On" : "Off"}</span>
                </span>
              )}
            </SettingField>
          </FormSection>
        )}
        {!compact && <Impact saved={saved} namers={namers} namersKnown={queries.every((q) => q.data !== undefined)} />}
      </FormShell>
      {del.dialogs}
    </>
  );
}

/**
 * What a group's route means for its members (#66): DoT through an HTTP or HTTPS proxy may be
 * refused (many allow CONNECT only to port 443), and nothing falls back to a direct connection.
 */
export function RouteNotes({ proxy, ids, known }: Readonly<{ proxy: ProxyDef | undefined; ids: string[]; known: UpstreamDef[] | undefined }>) {
  if (!proxy) return null;
  const dot = (known ?? []).filter((u) => ids.includes(u.id ?? "") && u.protocol === "dot");
  const httpProxy = proxy.protocol === "http" || proxy.protocol === "https";
  return (
    <div className="space-y-1 text-small">
      {httpProxy && dot.length > 0 && (
        <p role="note" className="text-attention-foreground">
          {dot.map((u) => u.name || u.id).join(", ")} {dot.length === 1 ? "uses" : "use"} DNS over TLS (port {dot[0]?.port ?? 853}). Many HTTP proxies allow tunnels only to port 443, so DNS over TLS may be refused through this proxy while DNS over HTTPS works.
        </p>
      )}
      <p className="text-muted-foreground">If the proxy can't be reached, the group's queries fail: nothing connects directly instead.</p>
    </div>
  );
}

const CRUMB = { label: "Upstreams", to: "/upstreams" } as const;

export function NewUpstreamGroupPage() {
  const navigate = useNavigate();
  const { preset }: NewFromPresetSearch = useSearch({ strict: false });
  return (
    <div className="space-y-4">
      <PageHeader title="New upstream group" crumbs={[CRUMB, { label: "New upstream group" }]} description="An upstream group is the set of resolvers a profile, or a forward zone, gets its answers from." />
      <GroupForm suggest={preset} onSaved={(id) => void navigate({ to: "/upstream-groups/$groupId", params: { groupId: id } })} />
    </div>
  );
}

export function UpstreamGroupPage() {
  const { groupId = "" } = useParams({ strict: false });
  const navigate = useNavigate();
  const group = useEntity("upstream-groups", groupId);
  const resolved = useGroupResolved(groupId);
  const upstreams = useEntities("upstreams");
  const profiles = useEntities("profiles");
  const zones = useEntities("forward-zones");
  const { namers, queries } = useNamers();
  const g = group.data;
  const transport = g && upstreams.data ? groupTransport(g.upstreams ?? [], upstreams.data) : null;
  const preset = presetOfView(resolved.data);
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span>
            Upstream group <SafeText>{g?.name || groupId}</SafeText>
          </span>
        }
        crumbs={[CRUMB, { label: <SafeText>{g?.name || groupId}</SafeText> }]}
        badges={
          g && (
            <PairBadges label="This upstream group">
              {preset && <PresetLink kind="group" title={preset.title} id={preset.id} badge />}
              <PairBadge k="Picks">{label(GROUP_STRATEGY, g.strategy)}</PairBadge>
              {transport && (
                <PairBadge k="Transport" tone={transport === "mixed" ? "critical" : transport === "plain" ? "attention" : "neutral"}>
                  {TRANSPORT_WORD[transport]}
                </PairBadge>
              )}
              <PairBadge k="Id" mono>
                {g.id ?? groupId}
              </PairBadge>
            </PairBadges>
          )
        }
        description="The set of resolvers a profile, or a forward zone, gets its answers from."
      />
      <ConfigRollout followKey={groupFollowKey(groupId)} title="This group's way to the edges" />
      <Panel title="What uses it" description="Profiles and forward zones, core's own resolver, the cross-check, and lookup providers whose servers are this group.">
        <UsedBy
          label="What uses it"
          consumers={consumersFrom([profiles, zones, ...queries], () => groupUsers(groupId, profiles.data ?? [], zones.data ?? [], namers))}
          none="Nothing uses it, so no query and no lookup goes through it."
        />
      </Panel>
      <QueryView query={group} what="The upstream group" rows={6}>
        {(saved) => (
          <QueryView query={resolved} what="Where the group's settings come from" rows={6}>
            {(view) => <GroupForm key={saved.id} saved={saved} view={view} onSaved={() => undefined} onDeleted={() => void navigate({ to: "/upstreams" })} />}
          </QueryView>
        )}
      </QueryView>
    </div>
  );
}

/** "The forward zone" for one, "3 forward zones:" for more. */
function countLead(n: number, one: string, many: string): string {
  return n === 1 ? one : String(n) + " " + many;
}
