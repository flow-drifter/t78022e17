import * as React from "react";
import { useNavigate, useParams } from "@tanstack/react-router";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { FormShell, useFormState } from "@/components/patterns/form-shell";
import { ImpactNote } from "@/components/patterns/impact";
import { PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Input } from "@/components/ui/input";
import { useDeleteEntity, useEntities, useEntity, useSaveEntity } from "@/api/queries";
import type { ForwardZoneDef } from "@/api/types";
import { slugFromName } from "@/lib/ids";
import { ZONE_FALLBACK, label, options } from "@/lib/terms";
import { endFollow, extractEffects, followEffects } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { isDnsName } from "@/features/network/addresses";
import { Choice } from "@/features/network/choice";
import { IdField, idProblem } from "@/features/network/id-field";
import { consumersFrom, forwardingGroupProblem, zoneUsers } from "@/features/network/references";
import { UsedBy, useDelete } from "@/features/network/used-by";
import { GroupPicker } from "./group-picker";
import { UPSTREAMS_FOLLOW } from "./upstream-page";

export const zoneFollowKey = (id: string) => `forward-zone:${id}`;

type Fallback = NonNullable<ForwardZoneDef["fallback"]>;

interface ZoneValues {
  id: string;
  zone: string;
  group: string;
  fallback: Fallback;
}

const LABELS: Record<string, string> = { id: "Id", zone: "Zone", group: "Upstream group", fallback: "While the group is down" };

const valuesOf = (z: ForwardZoneDef | undefined): ZoneValues => ({ id: z?.id ?? "", zone: z?.zone ?? "", group: z?.group ?? "", fallback: z?.fallback ?? "none" });

function validate(v: ZoneValues, isNew: boolean): Record<string, string> {
  const out: Record<string, string> = {};
  const zone = v.zone.trim();
  if (zone === "") out.zone = "Name the DNS zone, such as localdomain or 1.168.192.in-addr.arpa.";
  else if (zone !== zone.toLowerCase() || zone.endsWith(".") || !isDnsName(zone)) out.zone = "Write the zone in lowercase without a dot at the end, such as localdomain or 1.168.192.in-addr.arpa.";
  if (isNew) {
    const id = idProblem(v.id);
    if (id) out.id = id;
  }
  if (v.group === "") out.group = "Choose the upstream group that answers for this zone.";
  return out;
}

function ZoneForm({ saved, onSaved, onDeleted }: { saved?: ForwardZoneDef; onSaved: (id: string) => void; onDeleted?: () => void }) {
  const profiles = useEntities("profiles");
  const edges = useEdgeStatuses();
  const save = useSaveEntity("forward-zones");
  const remove = useDeleteEntity("forward-zones");
  const guard = usePageDraftGuard();
  const start = React.useMemo(() => valuesOf(saved), [saved]);
  const form = useFormState<ZoneValues, ForwardZoneDef | undefined>({
    initial: start,
    source: saved,
    validate: (v) => validate(v, !saved),
    save: async (v, { overwrite, base }) => {
      const body: ForwardZoneDef = { ...(saved ?? {}), id: saved?.id ?? v.id, zone: v.zone.trim(), group: v.group, fallback: v.fallback };
      const key = zoneFollowKey(body.id ?? "");
      const followId = followConfigChange(key, saved ? "Forward zone saved" : "Forward zone created", edges);
      try {
        const outcome = await save.mutateAsync(saved ? { id: saved.id ?? "", body, base: overwrite ? undefined : base } : { body });
        followEffects(key, extractEffects(outcome), followId);
      } catch (e) {
        endFollow(key, followId);
        throw e;
      }
      guard.allowNext();
      onSaved(body.id ?? "");
    },
  });
  const v = form.values;
  const idTyped = React.useRef(false);
  const users = profiles.data && saved ? zoneUsers(saved.id ?? "", profiles.data) : null;
  const del = useDelete({
    what: "forward zone",
    name: saved?.zone || saved?.id || "",
    consumers: consumersFrom([profiles], () => zoneUsers(saved?.id ?? "", profiles.data ?? [])),
    effect: "Names in the zone are resolved like any other name again.",
    none: "No profile lists it, so it routes nothing and nothing changes for any device.",
    run: () => {
      const followId = followConfigChange(UPSTREAMS_FOLLOW, `Forward zone ${saved?.zone || saved?.id} deleted`, edges);
      return remove.mutateAsync(saved?.id ?? "").then(
        (outcome) => {
          followEffects(UPSTREAMS_FOLLOW, extractEffects(outcome), followId);
          return outcome;
        },
        (e: unknown) => {
          endFollow(UPSTREAMS_FOLLOW, followId);
          throw e;
        },
      );
    },
    onDeleted: () => {
      guard.allowNext();
      onDeleted?.();
    },
  });
  return (
    <>
      <FormShell form={form} label={saved ? "Edit forward zone" : "New forward zone"} labels={LABELS} saveLabel={saved ? "Save forward zone" : "Create forward zone"} guard={guard} actions={saved && del.button}>
        <FormSection title="Basics">
          <Field label="Zone" required help="The DNS zone whose names go to the group below: a local domain (localdomain), or a reverse zone (1.168.192.in-addr.arpa). Names under it are included." {...form.field("zone")}>
            {(control) => (
              <Input
                {...control}
                value={v.zone}
                onChange={(e) => {
                  form.set("zone", e.target.value);
                  if (!saved && !idTyped.current) form.set("id", slugFromName(e.target.value));
                }}
                autoComplete="off"
                spellCheck={false}
                className="max-w-md font-mono"
              />
            )}
          </Field>
          {!saved && (
            <IdField
              value={v.id}
              onChange={(id) => {
                idTyped.current = id !== "";
                form.set("id", id);
              }}
              field={form.field("id")}
            />
          )}
          <GroupPicker
            label="Upstream group"
            required
            help="The resolvers that answer for this zone, usually the router or a local DNS server."
            purpose="The zone's names go to the group's upstreams, in the group's order. Groups of plain DNS upstreams and of encrypted ones are offered."
            field={form.field("group")}
            value={v.group || null}
            onChange={(g) => form.set("group", g ?? "")}
            problem={forwardingGroupProblem}
          />
          <Choice legend="While the group is down" options={options(ZONE_FALLBACK).map((o) => ({ value: o.value as Fallback, label: o.label, help: o.help }))} value={v.fallback} onChange={(f) => form.set("fallback", f)} field={form.field("fallback")} />
        </FormSection>
        <ImpactNote
          title="What this zone changes"
          unknown={saved && users === null ? "Which profiles list this zone is not known yet." : null}
          lines={[
            !saved && "A new forward zone routes nothing until a profile lists it (on the profile's page).",
            users && users.length === 0 && "No profile lists it, so it routes nothing.",
            users && users.length > 0 && `Devices on ${users.length === 1 ? "the profile" : `${users.length} profiles:`} ${users.map((c) => c.label).join(", ")} get this zone's names from the group above.`,
            "Names in a forward zone are not filtered: they skip bundles, lookup providers and response checks.",
            users && users.length > 0 && "Edges use the change once they apply it; an offline edge follows when it reconnects.",
          ]}
        />
      </FormShell>
      {del.dialogs}
    </>
  );
}

const CRUMB = { label: "Upstreams", to: "/upstreams" } as const;

export function NewForwardZonePage() {
  const navigate = useNavigate();
  return (
    <div className="space-y-4">
      <PageHeader title="New forward zone" crumbs={[CRUMB, { label: "New forward zone" }]} description="A forward zone sends the names of one DNS zone to an upstream group of its own, for the profiles that list it: a local domain answered by the router, for example." />
      <ZoneForm onSaved={(id) => void navigate({ to: "/forward-zones/$zoneId", params: { zoneId: id } })} />
    </div>
  );
}

export function ForwardZonePage() {
  const { zoneId = "" } = useParams({ strict: false });
  const navigate = useNavigate();
  const zone = useEntity("forward-zones", zoneId);
  const profiles = useEntities("profiles");
  const z = zone.data;
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span>
            Forward zone <SafeText mono>{z?.zone || zoneId}</SafeText>
          </span>
        }
        documentTitle={`Forward zone ${z?.zone || zoneId}`}
        crumbs={[CRUMB, { label: <SafeText>{z?.zone || zoneId}</SafeText> }]}
        badges={
          z && (
            <PairBadges label="This forward zone">
              <PairBadge k="Upstream group" to="/upstream-groups/$groupId" params={{ groupId: z.group ?? "" }} mono>
                {z.group ?? ""}
              </PairBadge>
              <PairBadge k="While the group is down">{label(ZONE_FALLBACK, z.fallback)}</PairBadge>
              <PairBadge k="Id" mono>
                {z.id ?? zoneId}
              </PairBadge>
            </PairBadges>
          )
        }
        description="Sends the names of one DNS zone to an upstream group of its own, for the profiles that list it."
      />
      <ConfigRollout followKey={zoneFollowKey(zoneId)} title="This zone's way to the edges" />
      <Panel title="Profiles that list it">
        <UsedBy label="Profiles that list it" consumers={consumersFrom([profiles], () => zoneUsers(zoneId, profiles.data ?? []))} none="No profile lists it, so it routes nothing. A profile lists its forward zones on the profile's page." />
      </Panel>
      <QueryView query={zone} what="The forward zone" rows={5}>
        {(saved) => <ZoneForm key={saved.id} saved={saved} onSaved={() => undefined} onDeleted={() => void navigate({ to: "/upstreams" })} />}
      </QueryView>
    </div>
  );
}
