import * as React from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { ArrowDownIcon, ArrowUpIcon, XIcon } from "lucide-react";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { FormShell, useFormState } from "@/components/patterns/form-shell";
import { ImpactNote } from "@/components/patterns/impact";
import { useListFocus } from "@/components/patterns/list-focus";
import { Explain, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { IdSelect } from "@/components/patterns/select";
import { SettingField } from "@/components/patterns/setting-field";
import { QueryView } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { AttentionCallout } from "@/components/patterns/attention";
import { useDeleteEntity, useEntities, useEntity, useSaveEntity, useSettings } from "@/api/queries";
import type { LookupProviderDef, Settings, UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { schemaProvenance } from "@/lib/provenance";
import { GROUP_STRATEGY, UPSTREAM_PROTOCOL, label, options } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { endFollow } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { joinBind } from "@/features/network/addresses";
import { Choice } from "@/features/network/choice";
import { IdField, idProblem, useNameAndId } from "@/features/network/id-field";
import { MAX_ASKED_MEMBERS, consumersFrom, encryptedGroupProblem, groupTransport, groupUsers, isPlainUpstream, lookupGroupOf, lookupGroupProblem, resolverGroupOf, type GroupNamers } from "@/features/network/references";
import { UsedBy, useDelete } from "@/features/network/used-by";
import { UPSTREAMS_FOLLOW } from "./upstream-page";

export const groupFollowKey = (id: string) => `upstream-group:${id}`;

/** Core's built-in group: profiles start on it, and core refuses to delete it (config/system.rs). */
export const SYSTEM_GROUP = "cloudflare";

type Strategy = NonNullable<UpstreamGroupDef["strategy"]>;

interface GroupValues {
  id: string;
  name: string;
  strategy: Strategy;
  upstreams: string[];
  optimistic: boolean;
}

const LABELS: Record<string, string> = { id: "Id", name: "Name", strategy: "How an upstream is picked", upstreams: "Upstreams", optimistic: "Answer from an expired cache entry while refreshing it" };

const valuesOf = (g: UpstreamGroupDef | undefined): GroupValues => ({ id: g?.id ?? "", name: g?.name ?? "", strategy: g?.strategy ?? "fastest", upstreams: g?.upstreams ?? [], optimistic: g?.optimistic ?? true });

/** What a transport is called in a sentence. */
export const TRANSPORT_WORD = { encrypted: "Encrypted", plain: "Plain (not encrypted)", mixed: "Mixed", unknown: "Not known", empty: "No upstreams" } as const;

function validate(v: GroupValues, isNew: boolean, all: UpstreamDef[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (v.name.trim() === "") out.name = "Give the group a name: profiles and forward zones choose it by this.";
  if (isNew) {
    const id = idProblem(v.id);
    if (id) out.id = id;
  }
  if (v.upstreams.length === 0) out.upstreams = "A group needs at least one upstream.";
  else if (all && groupTransport(v.upstreams, all) === "mixed") out.upstreams = "A group's upstreams are all encrypted (DNS over TLS, DNS over HTTPS) or all plain. Remove the ones of the other kind.";
  return out;
}

/**
 * The group's upstreams in order, with moving and removing, and adding one that is not in it yet.
 * After a move the focus stays on the row's button; after a removal it goes to the next row's
 * Remove, else the previous one's, else the control that adds an upstream (`useListFocus`). What
 * changed is announced once.
 */
function Members({ value, onChange, all, strategy, control }: { value: string[]; onChange: (v: string[]) => void; all: UpstreamDef[]; strategy: Strategy; control: { id: string; "aria-describedby"?: string } }) {
  const by = new Map(all.map((u) => [u.id ?? "", u]));
  const kind = groupTransport(value, all);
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
        <ol aria-label={strategy === "failover" ? "Upstreams in this group, in the order they are tried" : "Upstreams in this group"} className="divide-y rounded-md border">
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
          .filter((u) => !value.includes(u.id ?? ""))
          .map((u) => {
            const other = (kind === "encrypted" && isPlainUpstream(u)) || (kind === "plain" && !isPlainUpstream(u));
            return { value: u.id ?? "", label: `${u.name || u.id} (${label(UPSTREAM_PROTOCOL, u.protocol)}${other ? `; this group is ${kind}` : ""})`, disabled: other };
          })}
      />
    </div>
  );
}

/** What names upstream groups besides profiles and forward zones (#11): core's resolver, the cross-check, `dns` lookup providers. */
function useNamers(): { namers: GroupNamers; queries: { data: unknown; error: unknown }[] } {
  const settings = useSettings();
  const providers = useEntities("lookup-providers");
  return { namers: { settings: settings.data?.settings, lookupProviders: providers.data }, queries: [settings, providers] };
}

/**
 * Why a consumer that is not a profile would refuse the group's upstreams (#11): core's resolver
 * and the cross-check take 1 to 8 DNS over TLS or DNS over HTTPS upstreams, a `dns` lookup
 * provider 1 to 8 of one kind. Core refuses the group's save while any of them would.
 */
export function consumerRefusals(id: string, ids: string[], upstreams: UpstreamDef[], settings: Settings | undefined, providers: LookupProviderDef[] | undefined): string[] {
  const out: string[] = [];
  const core = encryptedGroupProblem(ids, upstreams);
  if (core && resolverGroupOf(settings) === id) out.push(`core's resolver uses this group, and ${core}`);
  if (core && settings?.crosscheck?.group === id) out.push(`the cross-check uses this group, and ${core}`);
  const lookup = lookupGroupProblem(ids, upstreams);
  const asking = (providers ?? []).filter((p) => lookupGroupOf(p) === id);
  if (lookup && asking.length > 0) out.push(`${asking.length === 1 ? "the lookup provider" : "the lookup providers"} ${asking.map((p) => p.name || p.id).join(", ")} ${asking.length === 1 ? "sends its" : "send their"} verdict queries to this group, and ${lookup}`);
  return out;
}

function Impact({ saved, namers, namersKnown }: { saved: UpstreamGroupDef | undefined; namers: GroupNamers; /** The settings and the lookup providers are read. */ namersKnown: boolean }) {
  const profiles = useEntities("profiles");
  const zones = useEntities("forward-zones");
  if (!saved) return <ImpactNote title="What uses this group" lines={["A new group resolves nothing until a profile, a forward zone, core's resolver, the cross-check or a lookup provider chooses it."]} />;
  // Never "nothing uses it" while a part of what could is unread.
  if (!profiles.data || !zones.data || !namersKnown) return <ImpactNote title="What uses this group" lines={[]} unknown="What uses this group (profiles, forward zones, core's resolver, the cross-check, lookup providers) is not known yet." />;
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
        settings.length > 0 && `${settings.map((c) => c.label).join(" and ")} ${settings.length === 1 ? "uses" : "use"} the changed upstreams from the save on, on core.`,
        lookups.length > 0 && `${countLead(lookups.length, "The lookup provider", "lookup providers:")} ${lookups.map((c) => c.label).join(", ")} ${lookups.length === 1 ? "asks" : "ask"} the changed upstreams once core and the edges have the change, as after a save of the provider (its self-test runs on core; cached verdicts are kept).`,
      ]}
    />
  );
}

/** What the order of a group's upstreams means, under its list. */
const membersHelp = (strategy: Strategy) =>
  strategy === "failover" ? "Tried from the top: the first one that answers gets the queries. All encrypted or all plain." : "The resolvers this group asks. With Fastest their order does not matter. All encrypted or all plain.";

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

/** The words of the group's form: editing a saved group or making a new one. */
const formWords = (saved: UpstreamGroupDef | undefined) => (saved ? { label: "Edit upstream group", save: "Save upstream group" } : { label: "New upstream group", save: "Create upstream group" });

/** The save bar's other action: Delete for a saved group (none for the built-in one), Cancel for a new one made in place. */
function GroupFormActions({ saved, system, del, onCancel }: { saved?: UpstreamGroupDef; system: boolean; del: React.ReactNode; onCancel?: () => void }) {
  if (saved) return system ? <span className="text-small text-muted-foreground">Built in: it can be changed, not deleted.</span> : del;
  return onCancel ? (
    <Button type="button" variant="outline" onClick={onCancel}>
      Cancel
    </Button>
  ) : null;
}

/**
 * An upstream group's form: on its page, and in the group picker for a group made at the point
 * of use (`onCancel`: the picker's dialog closes; `onSaved` gets the new group's id).
 */
export function GroupForm({ saved, onSaved, onDeleted, onCancel }: { saved?: UpstreamGroupDef; onSaved: (id: string, group: UpstreamGroupDef) => void; onDeleted?: () => void; onCancel?: () => void }) {
  const upstreams = useEntities("upstreams");
  const profiles = useEntities("profiles");
  const zones = useEntities("forward-zones");
  const { namers, queries } = useNamers();
  const edges = useEdgeStatuses();
  const save = useSaveEntity("upstream-groups");
  const remove = useDeleteEntity("upstream-groups");
  const guard = usePageDraftGuard();
  const start = React.useMemo(() => valuesOf(saved), [saved]);
  const all = upstreams.data;
  const form = useFormState<GroupValues, UpstreamGroupDef | undefined>({
    initial: start,
    source: saved,
    validate: (v) => validate(v, !saved, all),
    save: async (v, { overwrite, base }) => {
      const body: UpstreamGroupDef = { ...(saved ?? {}), id: saved?.id ?? v.id, name: v.name.trim(), strategy: v.strategy, upstreams: v.upstreams, optimistic: v.optimistic };
      const key = groupFollowKey(body.id ?? "");
      followConfigChange(key, saved ? "Upstream group saved" : "Upstream group created", edges);
      try {
        await save.mutateAsync(saved ? { id: saved.id ?? "", body, base: overwrite ? undefined : base } : { body });
      } catch (e) {
        endFollow(key);
        throw e;
      }
      guard.allowNext();
      onSaved(body.id ?? "", body);
    },
  });
  const v = form.values;
  const names = useNameAndId(form.set);
  const system = saved?.id === SYSTEM_GROUP;
  const del = useDelete({
    what: "upstream group",
    name: saved?.name || saved?.id || "",
    consumers: consumersFrom([profiles, zones, ...queries], () => groupUsers(saved?.id ?? "", profiles.data ?? [], zones.data ?? [], namers)),
    effect: "Its upstreams stay; they are only no longer asked through this group.",
    none: "Nothing uses it, so nothing changes for any device or lookup.",
    fixed: system ? "built in" : undefined,
    run: () => {
      followConfigChange(UPSTREAMS_FOLLOW, `Upstream group ${saved?.name || saved?.id} deleted`, edges);
      return remove.mutateAsync(saved?.id ?? "").catch((e: unknown) => {
        endFollow(UPSTREAMS_FOLLOW);
        throw e;
      });
    },
    onDeleted: () => {
      guard.allowNext();
      onDeleted?.();
    },
  });
  const refusals = saved && all ? consumerRefusals(saved.id ?? "", v.upstreams, all, namers.settings, namers.lookupProviders) : [];
  const words = formWords(saved);
  return (
    <>
      <FormShell
        form={form}
        label={words.label}
        labels={LABELS}
        saveLabel={words.save}
        guard={guard}
        actions={<GroupFormActions saved={saved} system={system} del={del.button} onCancel={onCancel} />}
      >
        <FormSection title="Basics">
          <Field label="Name" required help="How profiles and forward zones list the group." {...form.field("name")}>
            {(control) => <Input {...control} value={v.name} onChange={(e) => (saved ? form.set("name", e.target.value) : names.setName(e.target.value))} autoComplete="off" className="max-w-md" />}
          </Field>
          {!saved && <IdField value={v.id} onChange={names.setId} field={form.field("id")} />}
          <Field
            label="Upstreams"
            required
            help={membersHelp(v.strategy)}
            {...form.field("upstreams")}
            after={<TransportNote ids={v.upstreams} all={all} />}
          >
            {(control) => (all ? <Members value={v.upstreams} onChange={(x) => form.set("upstreams", x)} all={all} strategy={v.strategy} control={control} /> : <p className="text-small text-muted-foreground">Reading the upstreams…</p>)}
          </Field>
          <RefusalsNote refusals={refusals} />
          <Choice
            legend="How an upstream is picked"
            options={options(GROUP_STRATEGY).map((o) => ({ value: o.value as Strategy, label: o.label, help: o.help }))}
            value={v.strategy}
            onChange={(s) => form.set("strategy", s)}
            field={form.field("strategy")}
          />
        </FormSection>
        <FormSection title="Advanced" advanced notes={v.optimistic ? [] : [{ label: "Answer from an expired cache entry while refreshing it", value: "off" }]}>
          <SettingField
            label="Answer from an expired cache entry while refreshing it"
            help="A name asked again just after its cached answer expired gets that answer at once while the edge fetches a fresh one. Off: the device waits for the upstream."
            provenance={schemaProvenance("UpstreamGroupDef", "optimistic", v.optimistic, (d) => (d ? "on" : "off")) ?? undefined}
            onReset={() => form.set("optimistic", true)}
            {...form.field("optimistic")}
          >
            {(control) => (
              <span className="flex items-center gap-2 text-body">
                <Checkbox {...control} checked={v.optimistic} onCheckedChange={(c) => form.set("optimistic", c === true)} />
                <span aria-hidden>{v.optimistic ? "On" : "Off"}</span>
              </span>
            )}
          </SettingField>
        </FormSection>
        <Impact saved={saved} namers={namers} namersKnown={queries.every((q) => q.data !== undefined)} />
      </FormShell>
      {del.dialogs}
    </>
  );
}

const CRUMB = { label: "Upstreams", to: "/upstreams" } as const;

export function NewUpstreamGroupPage() {
  const navigate = useNavigate();
  return (
    <div className="space-y-4">
      <PageHeader title="New upstream group" crumbs={[CRUMB, { label: "New upstream group" }]} description="An upstream group is the set of resolvers a profile, or a forward zone, gets its answers from." />
      <GroupForm onSaved={(id) => void navigate({ to: "/upstream-groups/$groupId", params: { groupId: id } })} />
    </div>
  );
}

export function UpstreamGroupPage() {
  const { groupId = "" } = useParams({ strict: false });
  const navigate = useNavigate();
  const group = useEntity("upstream-groups", groupId);
  const upstreams = useEntities("upstreams");
  const profiles = useEntities("profiles");
  const zones = useEntities("forward-zones");
  const { namers, queries } = useNamers();
  const g = group.data;
  const transport = g && upstreams.data ? groupTransport(g.upstreams ?? [], upstreams.data) : null;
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
        {(saved) => <GroupForm key={saved.id} saved={saved} onSaved={() => undefined} onDeleted={() => void navigate({ to: "/upstreams" })} />}
      </QueryView>
      <Explain>
        Its upstreams are edited on{" "}
        <Link to="/upstreams" className="underline underline-offset-2">
          Upstreams
        </Link>
        .
      </Explain>
    </div>
  );
}

/** "The forward zone" for one, "3 forward zones:" for more. */
function countLead(n: number, one: string, many: string): string {
  return n === 1 ? one : String(n) + " " + many;
}
