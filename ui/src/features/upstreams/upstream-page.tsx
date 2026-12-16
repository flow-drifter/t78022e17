// One upstream (#11, #12; decision record 0220 "Upstreams and groups"). A standalone upstream may
// inherit its endpoint from an upstream preset (Cloudflare, Quad9, NextDNS by address slot) and set
// any field itself; the page shows each field's source with Reset, and a save sends only what is
// set here. A group's member (`owner`) is built from the group's preset: read-only here.
import * as React from "react";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { InfoIcon, PencilIcon, XIcon } from "lucide-react";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection, When } from "@/components/patterns/form";
import { FormShell, useFormState } from "@/components/patterns/form-shell";
import { ImpactNote, consumerKey } from "@/components/patterns/impact";
import { AddressListInput } from "@/components/patterns/inputs";
import { Facts, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { overrideChanges, type Overridden } from "@/components/patterns/overrides";
import { InheritAction, ProvenanceTag, SettingField, liveState } from "@/components/patterns/setting-field";
import { ErrorState, QueryView } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { StaleEntity } from "@/api/errors";
import { useDeleteEntity, useEntities, useEntity, useSaveEntity } from "@/api/queries";
import type { ResolvedView, UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { UPSTREAM_PROTOCOL, label, options } from "@/lib/terms";
import { endFollow, followEffects, type Follow } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { UPSTREAM_LAYERS, isPlain, mergeIntents, presetRefOf, sameJson, storedIntent, type PresetRef } from "@/features/lists/inherit";
import { ChangePresetDialog, InheritsPanel, PresetParams, RemovePresetDialog, liveFields, paramsProblem, presetOfView, type PresetField, type PresetInfo } from "@/features/lists/live";
import { isIpAddress, isUnspecified, joinBind, parsePort } from "@/features/network/addresses";
import { Choice } from "@/features/network/choice";
import { IdField, idProblem, useNameAndId } from "@/features/network/id-field";
import { consumersFrom, groupUsers, isPlainUpstream, upstreamUsers } from "@/features/network/references";
import { UsedBy, useDelete } from "@/features/network/used-by";
import { PresetLink, presetLayerLink } from "@/features/presets/preset-link";
import type { NewFromPresetSearch } from "@/features/presets/search";
import { PUBLIC_ROOTS } from "@/features/trust-stores/certificates";
import { TrustStorePicker } from "@/features/trust-stores/trust-store-picker";
import { OWNED_SEP, getUpstreamResolved, ownerOf, resolveUpstreamDraft, useDraftView, useUpstreamPresets, useUpstreamResolved } from "./data";

/** The key an upstream's change is followed under (features/rollout/follow.ts). */
export const upstreamFollowKey = (id: string) => `upstream:${id}`;
/** A change to the upstream objects as a whole (a delete) is followed under this. */
export const UPSTREAMS_FOLLOW = "upstreams:list";

type Protocol = NonNullable<UpstreamDef["protocol"]>;

/** The fields an upstream inherits (from Picket's defaults or its preset) and can set itself. */
type Live = "protocol" | "ip" | "port" | "tls_host" | "path" | "operator" | "block_page_ips" | "trust_store";
const LIVE: readonly Live[] = ["protocol", "ip", "port", "tls_host", "path", "operator", "block_page_ips", "trust_store"];

/** What the form edits. The fields set here are kept as typed (the port as text, so a half-typed one is still a draft); the others inherit. */
interface UpstreamValues {
  id: string;
  name: string;
  preset: PresetRef | null;
  own: Partial<Record<Live, string | string[]>>;
  /** The port set here is one a protocol choice put there, not one the user typed. */
  autoPort?: boolean;
}

const LABELS: Record<string, string> = {
  id: "Id",
  name: "Name",
  preset: "Preset",
  protocol: "Protocol",
  ip: "IP address",
  port: "Port",
  tls_host: "TLS name",
  path: "DNS-over-HTTPS path",
  operator: "Operator",
  block_page_ips: "Block page addresses",
  trust_store: "Trust store",
};

/** The port a protocol is usually served on. */
const DEFAULT_PORT: Record<Protocol, string> = { dot: "853", doh: "443", udp: "53", tcp: "53" };

/** A field's value as its control holds it: text, or a list of addresses. */
function textOf(k: Live, v: unknown): string | string[] {
  if (k === "block_page_ips") return Array.isArray(v) ? v.map(String) : [];
  if (v === null || v === undefined) return "";
  if (typeof v !== "string" && typeof v !== "number" && typeof v !== "boolean") return JSON.stringify(v);
  // Picket's default address is none (0.0.0.0): an upstream without a preset has its address typed.
  if (k === "ip" && (v === "0.0.0.0" || v === "::")) return "";
  return String(v);
}

/** A field's value in words, for Reset and the source tags. */
function sayField(k: Live, v: unknown): string {
  if (k === "protocol") return label(UPSTREAM_PROTOCOL, typeof v === "string" ? v : "");
  if (k === "block_page_ips") return Array.isArray(v) && v.length > 0 ? v.join(", ") : "none";
  if (k === "trust_store") return typeof v === "string" && v !== "" ? v : PUBLIC_ROOTS;
  if (v === null || v === undefined || v === "" || (k === "ip" && v === "0.0.0.0")) return "none";
  return typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? String(v) : JSON.stringify(v);
}

/** The form's values from core's view of the saved upstream: what it stores is what is set here. */
function valuesOf(view: ResolvedView | undefined): UpstreamValues {
  const stored = isPlain(view?.stored) ? view.stored : {};
  const own: UpstreamValues["own"] = {};
  for (const k of LIVE) if (Object.hasOwn(stored, k)) own[k] = textOf(k, stored[k]);
  return {
    id: typeof stored.id === "string" ? stored.id : "",
    name: typeof stored.name === "string" ? stored.name : "",
    preset: presetRefOf(stored),
    own,
  };
}

const START: UpstreamValues = { id: "", name: "", preset: null, own: {} };

/** The values in effect: what is set here over what the view says is inherited, as the controls hold them. */
function shownOf(v: UpstreamValues, view: ResolvedView | undefined) {
  const f = liveFields<Live>({ own: v.own, onChange: () => undefined, view, layers: UPSTREAM_LAYERS });
  const text = (k: Exclude<Live, "block_page_ips">) => textOf(k, f.value(k)) as string;
  return {
    protocol: (text("protocol") || "dot") as Protocol,
    ip: text("ip"),
    port: text("port"),
    tls_host: text("tls_host"),
    path: text("path"),
    operator: text("operator"),
    trust_store: text("trust_store"),
    block_page_ips: textOf("block_page_ips", f.value("block_page_ips")) as string[],
  };
}

/** A new upstream's id: core's rule, and `--`, which only a group's members hold. */
function idError(id: string): string | null {
  const problem = idProblem(id);
  if (problem) return problem;
  return id.includes(OWNED_SEP) ? "An id may not hold --: it is kept for the members of a group's preset." : null;
}

function presetError(v: UpstreamValues, presets: PresetInfo[] | undefined): string | null {
  if (!v.preset || !presets) return null;
  const info = presets.find((p) => p.id === v.preset?.id);
  // An address can name any preset (`?preset=`).
  return info ? paramsProblem(info.params_schema, v.preset.params) : `This release has no preset ${v.preset.id}. Choose another, or none.`;
}

function ipError(ip: string): string | null {
  if (!isIpAddress(ip)) return "Write the resolver's IP address, such as 1.1.1.1 or 2606:4700:4700::1111. An upstream is never looked up by name.";
  return isUnspecified(ip) ? "0.0.0.0 and :: are not a resolver's address." : null;
}

function pathError(protocol: Protocol, path: string): string | null {
  return protocol === "doh" && path !== "" && !path.startsWith("/") ? "The path starts with /, such as /dns-query." : null;
}

function operatorError(operator: string): string | null {
  if (operator === "") return "Say who runs this resolver, such as cloudflare, quad9 or lan.";
  return /^[A-Za-z0-9._-]{1,64}$/.test(operator) ? null : "1 to 64 letters, digits, dots, underscores and hyphens.";
}

function blockPageError(ips: string[]): string | null {
  if (ips.some((x) => !isIpAddress(x))) return "Each entry is one IP address: a range is not accepted here.";
  if (ips.length > 16) return "At most 16 addresses.";
  return new Set(ips).size === ips.length ? null : "Each address once.";
}

function validate(v: UpstreamValues, view: ResolvedView | undefined, isNew: boolean, presets: PresetInfo[] | undefined): Record<string, string> {
  // Until what the preset gives is read, the fields it gives cannot be judged.
  if (v.preset && !view) {
    const early: Record<string, string> = {};
    if (v.name.trim() === "") early.name = "Give the upstream a name: groups list it by this.";
    const id = isNew ? idError(v.id) : null;
    if (id) early.id = id;
    early.preset = "What this preset gives is not read yet.";
    return early;
  }
  const s = shownOf(v, view);
  // In the order the form shows them (the error summary lists them so).
  const found: Record<string, string | null> = {
    name: v.name.trim() === "" ? "Give the upstream a name: groups list it by this." : null,
    id: isNew ? idError(v.id) : null,
    preset: presetError(v, presets),
    ip: ipError(s.ip.trim()),
    port: parsePort(s.port) === null ? "A port is a whole number from 1 to 65535." : null,
    tls_host: !isPlainUpstream(s) && s.tls_host.trim() === "" ? "DNS over TLS and DNS over HTTPS need the name on the upstream's certificate." : null,
    path: pathError(s.protocol, s.path.trim()),
    operator: operatorError(s.operator.trim()),
    block_page_ips: blockPageError(s.block_page_ips.map((x) => x.trim())),
  };
  return Object.fromEntries(Object.entries(found).filter((e): e is [string, string] => e[1] !== null));
}

/**
 * What a save sends (decision record 0220): the managed fields (id, name, preset) and each field
 * set here, in core's types. A value that does not apply to the protocol is not sent, or is sent
 * as none where the preset gives one (core refuses a TLS name on plain DNS, a path on anything but
 * DoH, a trust store on anything but DoT and DoH).
 */
type Shown = ReturnType<typeof shownOf>;

/** Each field as core takes it, from the values in effect; null where it does not apply to the protocol. */
const SENT: Record<Live, (s: Shown, encrypted: boolean) => unknown> = {
  protocol: (s) => s.protocol,
  ip: (s) => s.ip.trim(),
  port: (s) => parsePort(s.port) ?? 0,
  tls_host: (s, encrypted) => (encrypted ? s.tls_host.trim() || null : null),
  path: (s) => (s.protocol === "doh" ? s.path.trim() || null : null),
  operator: (s) => s.operator.trim() || null,
  // A trust store's id; null is the public roots.
  trust_store: (s, encrypted) => (encrypted ? s.trust_store || null : null),
  block_page_ips: (s) => s.block_page_ips.map((x) => x.trim()).filter(Boolean),
};

/** The fields core refuses on this protocol: sent as none when a preset gives one. */
function notApplying(protocol: Protocol): Live[] {
  const out: Live[] = isPlainUpstream({ protocol }) ? ["tls_host", "trust_store"] : [];
  if (protocol !== "doh") out.push("path");
  return out;
}

function bodyOf(v: UpstreamValues, view: ResolvedView | undefined): Record<string, unknown> {
  const s = shownOf(v, view);
  const encrypted = !isPlainUpstream(s);
  const inherited = isPlain(view?.inherited) ? view.inherited : {};
  const body: Record<string, unknown> = { id: v.id, name: v.name.trim(), preset: v.preset };
  for (const k of LIVE) if (Object.hasOwn(v.own, k)) body[k] = SENT[k](s, encrypted);
  for (const k of notApplying(s.protocol)) if (inherited[k] != null && !Object.hasOwn(body, k)) body[k] = null;
  return body;
}

/** Whom the groups that list the upstream answer, in words (each user once, by its id). */
function forWhom(users: Map<string, string>): string {
  if (users.size === 0) return ", but no profile or forward zone uses those groups";
  const more = users.size > 6 ? ` and ${users.size - 6} more` : "";
  return `, for ${[...users.values()].slice(0, 6).join(", ")}${more}`;
}

/** Which groups send queries to the upstream, and for whom. */
function reachLine(mine: UpstreamGroupDef[], users: Map<string, string>, saved: boolean): string {
  if (mine.length === 0) return saved ? "No upstream group lists it, so no query is sent to it. Add it to a group to use it." : "A new upstream answers nothing until an upstream group lists it.";
  const groups = mine.length === 1 ? "The group" : `${mine.length} groups:`;
  const verb = mine.length === 1 ? "sends" : "send";
  return `${groups} ${mine.map((g) => g.name || g.id).join(", ")} ${verb} queries to it${forWhom(users)}.`;
}

/** Which groups and, through them, which profiles a change to this upstream reaches. */
function Impact({ protocol, saved }: { protocol: Protocol; saved: UpstreamDef | undefined }) {
  const groups = useEntities("upstream-groups");
  const profiles = useEntities("profiles");
  const zones = useEntities("forward-zones");
  if (!groups.data || !profiles.data || !zones.data) return <ImpactNote title="What uses this upstream" lines={[]} unknown="Which groups and profiles use this upstream is not known yet." />;
  const mine = saved ? groups.data.filter((g) => (g.upstreams ?? []).includes(saved.id ?? "")) : [];
  const users = new Map(mine.flatMap((g) => groupUsers(g.id ?? "", profiles.data, zones.data).map((c) => [consumerKey(c), `${c.kind.toLowerCase()} ${c.label}`] as const)));
  return (
    <ImpactNote
      title="What uses this upstream"
      lines={[
        reachLine(mine, users, !!saved),
        isPlainUpstream({ protocol }) && "Queries to it are not encrypted, so core accepts it only on a private or loopback address.",
        mine.length > 0 && "Edges use the change once they apply it; an offline edge follows when it reconnects. Answers cached from its groups are fetched again.",
      ]}
    />
  );
}

/** The fields a preset change can change, for its preview: a preset never chooses the trust store. */
const PRESET_FIELDS: PresetField[] = LIVE.filter((k) => k !== "trust_store").map((k) => ({ path: k, label: LABELS[k] ?? k, say: (v: unknown) => sayField(k, v) }));

/** "Start from": a preset with its parameters, or none (every field typed here). For a new upstream. */
function StartFrom({ presets, value, onChange, error }: { presets: PresetInfo[]; value: PresetRef | null; onChange: (p: PresetRef | null) => void; error: { id: string; error: string | null } }) {
  const info = presets.find((p) => p.id === value?.id);
  return (
    <FormSection title="Start from" description="A preset gives the endpoint of one of a service's resolver addresses. The upstream inherits it as Picket builds it: a release that changes the service's address, TLS name or path changes this upstream too, except where it overrides a field.">
      <Choice
        legend="Preset"
        options={[...presets.map((p) => ({ value: p.id, label: `${p.title} (${p.id})`, help: p.description })), { value: "", label: "No preset", help: "Type the resolver's address, protocol and TLS name yourself." }]}
        value={value?.id ?? ""}
        onChange={(id) => onChange(id ? { id, params: {} } : null)}
        field={error}
      />
      {info && value && <PresetParams schema={info.params_schema} value={value.params} onChange={(params) => onChange({ id: value.id, params })} idPrefix="upstream-preset" />}
    </FormSection>
  );
}

/** Change preset… and Remove preset, on a saved upstream's "Inherits from". */
function PresetActions({ presets, v, view, source, set, isSet }: { presets: PresetInfo[]; v: UpstreamValues; view: ResolvedView; source: ResolvedView | undefined; set: (p: PresetRef | null) => void; isSet: (k: string) => boolean }) {
  const [open, setOpen] = React.useState<"change" | "remove" | null>(null);
  const current = presetOfView(source);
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
          description="Every field not overridden follows the preset you choose. Nothing is saved until you save the upstream."
          presets={presets}
          current={v.preset}
          view={source ?? view}
          resolve={(preset) => resolveUpstreamDraft({ ...bodyOf(v, source), preset })}
          queryKey={["upstream-draft", "change", v.id]}
          fields={PRESET_FIELDS}
          isSet={isSet}
          onApply={(p) => {
            set(p);
            setOpen(null);
          }}
          onClose={() => setOpen(null)}
        />
      )}
      {open === "remove" && (
        <RemovePresetDialog
          title={current ? `Preset ${current.title} (${current.id})` : "The preset"}
          view={source ?? view}
          resolve={() => resolveUpstreamDraft({ ...bodyOf(v, source), preset: null })}
          queryKey={["upstream-draft", "remove", v.id]}
          fields={PRESET_FIELDS}
          isSet={isSet}
          onApply={() => {
            set(null);
            setOpen(null);
          }}
          onClose={() => setOpen(null)}
        />
      )}
    </>
  );
}

type SaveUpstream = (args: { id?: string; body: Record<string, unknown>; check?: () => Promise<void> }) => Promise<unknown>;

/**
 * A merged intent may keep a field the other side set that its protocol refuses (DoT here, a path
 * there): those go as when the form sends them. Core says which protocol the intent comes to.
 */
async function forProtocol(intent: Record<string, unknown>): Promise<Record<string, unknown>> {
  const { id, name, preset, protocol } = intent;
  const view = await resolveUpstreamDraft({ id, name, preset, ...(protocol === undefined ? {} : { protocol }) });
  const inherited = isPlain(view.inherited) ? view.inherited : {};
  const effective = isPlain(view.effective) ? view.effective : {};
  const out = { ...intent };
  for (const k of notApplying((effective.protocol ?? "dot") as Protocol)) {
    if (inherited[k] != null) out[k] = null;
    else if (out[k] != null) Reflect.deleteProperty(out, k);
  }
  return out;
}

/**
 * Saves a saved upstream's stored form (#12): core's stored intent is what the save checks, and
 * "Save mine over it" (`overwrite`) merges the draft's fields into what core holds now.
 */
async function updateUpstream(send: SaveUpstream, id: string, body: Record<string, unknown>, base: ResolvedView | undefined, overwrite: boolean): Promise<unknown> {
  let against = base;
  let sent = body;
  if (overwrite) {
    const current = await getUpstreamResolved(id);
    sent = mergeIntents(storedIntent(against?.stored, UPSTREAM_LAYERS), body, storedIntent(current.stored, UPSTREAM_LAYERS), UPSTREAM_LAYERS);
    sent = await forProtocol(sent);
    against = current;
  }
  const check = async () => {
    const now = await getUpstreamResolved(id);
    if (!sameJson(storedIntent(now.stored, UPSTREAM_LAYERS), storedIntent(against?.stored, UPSTREAM_LAYERS))) throw new StaleEntity(now.effective);
  };
  return send({ id, body: sent, check });
}

/**
 * The values once a protocol is chosen: the port follows while it is still the one the previous
 * protocol suggested, or none is shown yet (what is inherited is still being read).
 */
function withProtocol(v: UpstreamValues, shown: Shown, p: Protocol, inheritedPort: unknown): UpstreamValues {
  const next: UpstreamValues["own"] = { ...v.own, protocol: p };
  const unread = shown.port === "" && !Object.hasOwn(v.own, "port");
  if (!unread && shown.port !== DEFAULT_PORT[shown.protocol]) return { ...v, own: next };
  if (textOf("port", inheritedPort) === DEFAULT_PORT[p]) {
    Reflect.deleteProperty(next, "port");
    return { ...v, own: next, autoPort: false };
  }
  next.port = DEFAULT_PORT[p];
  return { ...v, own: next, autoPort: true };
}

/** The Endpoint section's fields that apply to the protocol, for its tally. */
function endpointFields(shown: Shown): Live[] {
  const encrypted = !isPlainUpstream(shown);
  return LIVE.filter((k) => k !== "block_page_ips" && k !== "trust_store" && (k !== "tls_host" || encrypted) && (k !== "path" || shown.protocol === "doh"));
}

/** A saved upstream's "Inherits from": the chain, what is set here, Change and Remove preset, and what a save does to the preset. */
function UpstreamInherits({ v, view, source, presets, items, onInherit, isSet, setPreset }: { items: Overridden[]; onInherit: (keys: string[]) => void; v: UpstreamValues; view: ResolvedView; source: ResolvedView | undefined; presets: PresetInfo[] | undefined; isSet: (k: string) => boolean; setPreset: (p: PresetRef | null) => void }) {
  const problem = source?.preset_problem;
  return (
    <InheritsPanel
      view={source ?? view}
      own="This upstream"
      what="upstream"
      items={items}
      onInherit={onInherit}
      preset={presetLayerLink("upstream")}
      problem={
        problem ? (
          <p role="alert" className="text-small text-critical-foreground">
            Core cannot apply the preset {v.preset?.id}: {problem}. Change its parameters or remove it.
          </p>
        ) : null
      }
    >
      {presets && <PresetActions presets={presets} v={v} view={view} source={source} set={setPreset} isSet={isSet} />}
      {!sameJson(v.preset, presetRefOf(view.stored)) && (
        <span className="text-small text-muted-foreground" data-slot="preset-note">
          {v.preset ? "Saving makes it inherit from this preset: every field not overridden follows it." : "Saving removes the preset: where nothing is overridden, Picket's defaults apply."}
        </span>
      )}
    </InheritsPanel>
  );
}

/** The block page addresses in effect when there are none, in words: set so here, the preset's, or the default. */
function noBlockPage(isSet: boolean, fromPreset: boolean): string {
  if (isSet) return "None: overridden here.";
  return fromPreset ? "None: the preset says this resolver doesn't answer with a block page." : "None.";
}

/** Delete for a saved upstream: what uses it (its groups), followed to the edges. */
function useUpstreamDelete(saved: UpstreamDef | undefined, onDeleted: () => void) {
  const groups = useEntities("upstream-groups");
  const edges = useEdgeStatuses();
  const remove = useDeleteEntity("upstreams");
  const id = saved?.id ?? "";
  const name = saved?.name || id;
  return useDelete({
    what: "upstream",
    name,
    consumers: consumersFrom([groups], () => upstreamUsers(id, groups.data ?? [])),
    effect: "No query is sent to it any more.",
    none: "No upstream group lists it, so nothing changes for any device.",
    run: () => {
      const follow = followConfigChange(UPSTREAMS_FOLLOW, `Upstream ${name} deleted`, edges);
      return remove.mutateAsync(id).then(
        (outcome) => {
          followEffects(UPSTREAMS_FOLLOW, outcome.effects, follow);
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

function UpstreamForm({ saved, view, suggest, onSaved, onDeleted }: { saved?: UpstreamDef; view?: ResolvedView; /** The preset a new one starts on. */ suggest?: string; onSaved: (id: string) => void; onDeleted?: () => void }) {
  const presets = useUpstreamPresets();
  const edges = useEdgeStatuses();
  const save = useSaveEntity("upstreams");
  const guard = usePageDraftGuard();
  const start = React.useMemo(() => (view ? valuesOf(view) : { ...START, preset: suggest ? { id: suggest, params: {} } : null }), [view, suggest]);
  // What the draft inherits: core's view of the saved upstream, or of the draft while it names
  // another preset (or is new).
  const [preset, setPreset] = React.useState<PresetRef | null>(start.preset);
  const changed = !saved || !sameJson(preset, presetRefOf(view?.stored));
  const draft = useDraftView("upstream", changed ? { id: "draft", name: "draft", preset } : null);
  const draftView = draft.data && sameJson(presetRefOf(draft.data.stored), preset) ? draft.data : undefined;
  const source = changed ? draftView : view;
  const form = useFormState<UpstreamValues, ResolvedView | undefined>({
    initial: start,
    source: view,
    validate: (v) => validate(v, source, !saved, presets.data),
    save: async (v, { overwrite, base }) => {
      const body = bodyOf(v, source);
      const key = upstreamFollowKey(v.id);
      const follow = followConfigChange(key, saved ? "Upstream saved" : "Upstream created", edges);
      try {
        const outcome = saved ? await updateUpstream(save.mutateAsync, v.id, body, base ?? view, overwrite) : await save.mutateAsync({ body });
        followEffects(key, (outcome as { effects?: NonNullable<Follow["effects"]> }).effects, follow);
      } catch (e) {
        endFollow(key, follow);
        throw e;
      }
      guard.allowNext();
      onSaved(v.id);
    },
  });
  const v = form.values;
  if (!sameJson(v.preset, preset)) setPreset(v.preset);
  const names = useNameAndId((k, x) => form.set(k, x));
  const live = liveFields<Live>({ own: v.own, onChange: (own) => form.set("own", own as UpstreamValues["own"]), view: source, layers: UPSTREAM_LAYERS });
  const shown = shownOf(v, source);
  const encrypted = !isPlainUpstream(shown);
  const setText = (k: Live, x: string | string[]) => live.set(k, x);
  const prov = (k: Live) => live.prov(k, (x) => sayField(k, x));
  const fieldProps = (k: Live) => ({ provenance: prov(k), onReset: () => live.reset(k), ...form.field(k) });
  const del = useUpstreamDelete(saved, () => {
    guard.allowNext();
    onDeleted?.();
  });
  // A port the protocol choice put there goes back with the protocol; a typed one stays.
  const resetProtocol = () => {
    const next = { ...v.own };
    Reflect.deleteProperty(next, "protocol");
    if (v.autoPort) Reflect.deleteProperty(next, "port");
    form.set("own", next);
    // Cleared, not false: the start state has no such key, so the form isn't left "changed".
    form.set("autoPort", undefined);
  };
  const presetName = presetOfView(source);
  return (
    <>
      {saved && view && <UpstreamInherits v={v} view={view} source={source} presets={presets.data} items={live.overridden(LIVE.map((key) => ({ key, label: LABELS[key] ?? key, say: (x) => sayField(key, x) })))} onInherit={(keys) => live.reset(...(keys as Live[]))} isSet={(k) => live.isSet(k as Live)} setPreset={(p) => form.set("preset", p)} />}
      <FormShell form={form} label={saved ? "Edit upstream" : "New upstream"} labels={LABELS} saveLabel={saved ? "Save upstream" : "Create upstream"} guard={guard} actions={saved && del.button} changes={overrideChanges(new Map(Object.entries(start.own)), new Map(Object.entries(v.own)))}>
        {!saved && presets.data && <StartFrom presets={presets.data} value={v.preset} onChange={(p) => form.set("preset", p)} error={form.field("preset")} />}
        {changed && !draftView && draft.error ? <ErrorState error={draft.error} onRetry={() => void draft.refetch()} /> : null}
        <FormSection title="Basics">
          <Field label="Name" required help="How the upstream is listed in its groups. It is the upstream's own: a preset never sets it." {...form.field("name")}>
            {(control) => <Input {...control} value={v.name} onChange={(e) => (saved ? form.set("name", e.target.value) : names.setName(e.target.value))} autoComplete="off" className="max-w-md" />}
          </Field>
          {!saved && <IdField value={v.id} onChange={names.setId} field={form.field("id")} />}
        </FormSection>
        <FormSection
          title="Endpoint"
          tally={live.tally(endpointFields(shown))}
          description={
            presetName ? (
              <>
                Where the resolver is and who runs it. Each field follows <PresetLink kind="upstream" title={presetName.title} id={presetName.id} /> until you type a value of your own; Inherit gives it back.
              </>
            ) : (
              "Where the resolver is and who runs it."
            )
          }
        >
          <Choice
            legend="Protocol"
            help="How edges reach this resolver. A group holds either encrypted or plain upstreams, never both."
            options={options(UPSTREAM_PROTOCOL).map((o) => ({ value: o.value as Protocol, label: o.label, help: o.help }))}
            value={shown.protocol}
            onChange={(p) => {
              const next = withProtocol(v, shown, p, live.inherited("port"));
              form.set("own", next.own);
              form.set("autoPort", next.autoPort);
            }}
            field={form.field("protocol")}
            live={liveState(true, prov("protocol"))}
            source={<ProvenanceTag provenance={prov("protocol")} />}
            after={<InheritAction label="Protocol" provenance={prov("protocol")} onReset={resetProtocol} />}
          />
          <SettingField
            {...fieldProps("ip")}
            label="IP address"
            required
            help={
              encrypted
                ? "The resolver's address. An upstream is reached by address and never looked up by name, so resolving never depends on itself."
                : "The resolver's address on your own network: core accepts a plain upstream only on a private or loopback address."
            }
          >
            {(control) => <Input {...control} value={shown.ip} onChange={(e) => setText("ip", e.target.value)} autoComplete="off" spellCheck={false} placeholder={encrypted ? "1.1.1.1" : "192.168.1.2"} className="font-mono" />}
          </SettingField>
          <SettingField {...fieldProps("port")} label="Port" required>
            {(control) => <Input {...control} value={shown.port} onChange={(e) => {
              setText("port", e.target.value);
              form.set("autoPort", false);
            }} inputMode="numeric" autoComplete="off" className="max-w-32 font-mono" />}
          </SettingField>
          <When applies={encrypted}>
            <SettingField {...fieldProps("tls_host")} label="TLS name" required help="The name on the upstream's certificate, such as one.one.one.one. The edge refuses the upstream when its certificate does not carry this name.">
              {(control) => <Input {...control} value={shown.tls_host} onChange={(e) => setText("tls_host", e.target.value)} autoComplete="off" spellCheck={false} className="max-w-md font-mono" />}
            </SettingField>
          </When>
          <When applies={shown.protocol === "doh"}>
            <SettingField {...fieldProps("path")} label="DNS-over-HTTPS path" help="The path the resolver serves queries on. Empty: /dns-query.">
              {(control) => <Input {...control} value={shown.path} onChange={(e) => setText("path", e.target.value)} placeholder="/dns-query" autoComplete="off" spellCheck={false} className="max-w-md font-mono" />}
            </SettingField>
          </When>
          <SettingField
            {...fieldProps("operator")}
            label="Operator"
            required
            help="Who runs this resolver, in one word: cloudflare, quad9, lan. Core uses it to keep the cross-check independent: it refuses a cross-check upstream run by the same operator as an upstream that forwards queries."
          >
            {(control) => <Input {...control} value={shown.operator} onChange={(e) => setText("operator", e.target.value)} autoComplete="off" spellCheck={false} className="max-w-md" />}
          </SettingField>
        </FormSection>
        <FormSection title="What its answers mean" tally={live.tally(["block_page_ips"])} description="How the cross-check reads this resolver's answers.">
          <SettingField
            {...fieldProps("block_page_ips")}
            label="Block page addresses"
            help="Addresses this resolver answers with when it blocks a name; the cross-check treats an answer holding one like a sinkhole answer."
            effective={shown.block_page_ips.length === 0 ? noBlockPage(live.isSet("block_page_ips"), live.origin("block_page_ips").source === "preset") : undefined}
          >
            {(control) => <AddressListInput {...control} value={shown.block_page_ips} onChange={(x) => setText("block_page_ips", x)} placeholder="Add an address, such as 146.112.61.104" />}
          </SettingField>
        </FormSection>
        <When applies={encrypted}>
          <FormSection
            title="Advanced"
            advanced
            inherits
            tally={live.tally(["trust_store"])}
            description="Which certificate authorities are accepted for this upstream."
            notes={live.isSet("trust_store") ? [{ label: "Trust store", value: sayField("trust_store", shown.trust_store) }] : []}
            errors={form.field("trust_store").error ? 1 : 0}
          >
            <SettingField
              {...fieldProps("trust_store")}
              label="Trust store"
              help="The certificate authorities that vouch for this resolver's certificate. Choose a trust store for a resolver whose certificate comes from your own authority: its certificates are trusted beside the public ones, or alone if the store turns those off."
              effective={shown.trust_store === "" ? `${PUBLIC_ROOTS} are trusted.` : undefined}
            >
              {(control) => (
                <TrustStorePicker
                  {...control}
                  value={shown.trust_store || null}
                  onChange={(id) => setText("trust_store", id ?? "")}
                  purpose="The certificate authorities whose certificates are accepted for this resolver, by edges and by core: beside the public ones, or in their place, as the trust store says."
                />
              )}
            </SettingField>
          </FormSection>
        </When>
        <Impact protocol={shown.protocol} saved={saved} />
      </FormShell>
      {del.dialogs}
    </>
  );
}

/**
 * A group's member (`owner`): built from the group's preset on every read, with no settings of its
 * own (decision record 0220). Read-only, with why, and the way to leave it out.
 */
function OwnedUpstream({ view, owner }: { view: ResolvedView; owner: string }) {
  const groups = useEntities("upstream-groups");
  const group = groups.data?.find((g) => g.id === owner);
  const eff = isPlain(view.effective) ? view.effective : {};
  const preset = presetOfView(view);
  const live = liveFields<Live>({ own: {}, onChange: () => undefined, view, layers: UPSTREAM_LAYERS });
  const shown = (k: Live) => sayField(k, eff[k]);
  const row = (k: Live): [React.ReactNode, React.ReactNode] => [
    LABELS[k],
    <span key={k} className="flex flex-wrap items-baseline gap-x-2">
      {k === "protocol" || k === "operator" || k === "trust_store" ? <SafeText>{shown(k)}</SafeText> : <Mono>{shown(k)}</Mono>}
      <ProvenanceTag provenance={live.prov(k, (x) => sayField(k, x))} />
    </span>,
  ];
  const encrypted = eff.protocol === "dot" || eff.protocol === "doh";
  const rows = LIVE.filter((k) => (k !== "path" || eff.protocol === "doh") && (k !== "tls_host" || eff.tls_host) && (k !== "trust_store" || encrypted)).map(row);
  return (
    <>
      <section role="note" aria-label="Member of a group" className="flex gap-3 rounded-lg border border-primary/40 bg-accent/40 p-3 text-body" data-slot="owned-banner">
        <InfoIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
        <div className="space-y-1">
          <p className="font-semibold">
            Member of group{" "}
            <Link to="/upstream-groups/$groupId" params={{ groupId: owner }} className="underline underline-offset-2">
              <SafeText>{group?.name || owner}</SafeText>
            </Link>{" "}
            — built from its preset; change the group to leave it out.
          </p>
          <p className="text-small text-muted-foreground">
            A group&apos;s member takes no settings of its own: Picket builds it from the group&apos;s preset every time it is read, so it follows the service&apos;s addresses. To use another port or trust store, make an upstream of your own from the same preset and add it to the group.
          </p>
        </div>
      </section>
      <Panel title="Endpoint" description={preset ? <>Every field comes from <PresetLink kind="upstream" title={preset.title} id={preset.id} />.</> : undefined}>
        <Facts items={rows} />
      </Panel>
    </>
  );
}

const CRUMB = { label: "Upstreams", to: "/upstreams" } as const;

export function NewUpstreamPage() {
  const navigate = useNavigate();
  const { preset }: NewFromPresetSearch = useSearch({ strict: false });
  return (
    <div className="space-y-4">
      <PageHeader title="New upstream" crumbs={[CRUMB, { label: "New upstream" }]} description="An upstream is one resolver the edges ask, reached by IP address. It answers nothing until an upstream group lists it." />
      <UpstreamForm suggest={preset} onSaved={(id) => void navigate({ to: "/upstreams/$upstreamId", params: { upstreamId: id } })} />
    </div>
  );
}

export function UpstreamPage() {
  const { upstreamId = "" } = useParams({ strict: false });
  const navigate = useNavigate();
  const upstream = useEntity("upstreams", upstreamId);
  const resolved = useUpstreamResolved(upstreamId);
  const groups = useEntities("upstream-groups");
  const u = upstream.data;
  const owner = ownerOf(u);
  const preset = presetOfView(resolved.data);
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span>
            Upstream <SafeText>{u?.name || upstreamId}</SafeText>
          </span>
        }
        crumbs={[CRUMB, { label: <SafeText>{u?.name || upstreamId}</SafeText> }]}
        badges={
          u && (
            <PairBadges label="This upstream">
              {owner && (
                <PairBadge k="Member of" to="/upstream-groups/$groupId" params={{ groupId: owner }}>
                  {groups.data?.find((g) => g.id === owner)?.name || owner}
                </PairBadge>
              )}
              {preset && <PresetLink kind="upstream" title={preset.title} id={preset.id} badge />}
              <PairBadge k="Protocol">{label(UPSTREAM_PROTOCOL, u.protocol)}</PairBadge>
              <PairBadge k="Address" mono>
                {joinBind(u.ip ?? "", u.port ?? 0)}
              </PairBadge>
              {u.operator && <PairBadge k="Operator">{u.operator}</PairBadge>}
              <PairBadge k="Id" mono>
                {u.id ?? upstreamId}
              </PairBadge>
            </PairBadges>
          )
        }
        description="One resolver the edges ask, reached by IP address. Queries go to it through the upstream groups that list it."
      />
      <ConfigRollout followKey={upstreamFollowKey(upstreamId)} title="This upstream's way to the edges" />
      <Panel title="Upstream groups that list it">
        <UsedBy
          label="Upstream groups that list it"
          consumers={consumersFrom([groups], () => upstreamUsers(upstreamId, groups.data ?? []))}
          none={
            <>
              No upstream group lists it, so no query is sent to it. Add it to a group on{" "}
              <Link to="/upstreams" className="underline underline-offset-2">
                Upstreams
              </Link>
              .
            </>
          }
        />
      </Panel>
      <QueryView query={upstream} what="The upstream" rows={6}>
        {(saved) => (
          <QueryView query={resolved} what="Where the upstream's settings come from" rows={6}>
            {(view) =>
              ownerOf(saved) ? (
                <OwnedUpstream view={view} owner={ownerOf(saved) ?? ""} />
              ) : (
                <UpstreamForm key={saved.id} saved={saved} view={view} onSaved={() => undefined} onDeleted={() => void navigate({ to: "/upstreams" })} />
              )
            }
          </QueryView>
        )}
      </QueryView>
    </div>
  );
}
