// A network's page and the form that makes one (decision record 0220, "Networks"): its name, its
// id (new ones only) and its entries, with what uses it. A built-in network is shown read-only.
// The same form makes a network at the point of use, in the network picker.
import * as React from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { FormShell, useFormState } from "@/components/patterns/form-shell";
import { ImpactNote } from "@/components/patterns/impact";
import { AddressListInput } from "@/components/patterns/inputs";
import { Explain, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { QueryView } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useDeleteEntity, useEdges, useEntities, useEntity, useSaveEntity, useSettings } from "@/api/queries";
import type { NetworkDef } from "@/api/types";
import { consumersFrom } from "@/features/network/references";
import { IdField, idProblem, useNameAndId } from "@/features/network/id-field";
import { UsedBy, useDelete } from "@/features/network/used-by";
import { MAX_ENTRIES, entryKind, networkUsers } from "./model";

interface NetworkValues {
  id: string;
  name: string;
  entries: string[];
}

const LABELS: Record<string, string> = { id: "Id", name: "Name", entries: "Addresses" };

const valuesOf = (n: NetworkDef | undefined): NetworkValues => ({ id: n?.id ?? "", name: n?.name ?? "", entries: n?.entries ?? [] });

/** What core refuses of a network (config/networks.rs), said before a save. */
function validate(v: NetworkValues, isNew: boolean, builtIn: (id: string) => boolean): Record<string, string> {
  const out: Record<string, string> = {};
  if (v.name.trim() === "") out.name = "Give the network a name: pickers list it by this.";
  if (isNew) {
    const id = idProblem(v.id) ?? (builtIn(v.id) ? `${v.id} is a built-in network's id: choose another one.` : null);
    if (id) out.id = id;
  }
  if (v.entries.length === 0) out.entries = "A network needs at least one address range, address or MAC address.";
  else if (v.entries.length > MAX_ENTRIES) out.entries = `A network holds at most ${MAX_ENTRIES} entries; this one has ${v.entries.length}.`;
  else if (v.entries.some((e) => entryKind(e) === null)) out.entries = "Remove the entries that are not an address, an address range or a MAC address.";
  return out;
}

/** What the users of a saved network get from a change: profiles and edges once the edges apply it, the web port at once. */
function Impact({ saved }: { saved: NetworkDef | undefined }) {
  if (!saved) return <ImpactNote title="What uses this network" lines={["A new network changes nothing until a profile, an edge's firewall or a setting names it."]} />;
  return (
    <ImpactNote
      title="What a change reaches"
      lines={[
        "Profiles and edges that name it get the change once each edge applies its new configuration; an offline edge follows when it reconnects.",
        "Settings' allow lists that name it apply the change at once, to every request after the save.",
      ]}
    />
  );
}

/** The save bar's other action: Delete for a saved network, Cancel for a new one made in place. */
function FormActions({ saved, del, onCancel }: { saved?: NetworkDef; del: React.ReactNode; onCancel?: () => void }) {
  if (saved) return del;
  return onCancel ? (
    <Button type="button" variant="outline" onClick={onCancel}>
      Cancel
    </Button>
  ) : null;
}

/**
 * A network's form: on its page, and in the network picker for one made at the point of use
 * (`onCancel`: the picker's dialog goes back; `onSaved` gets the new network).
 */
export function NetworkForm({ saved, onSaved, onDeleted, onCancel, saveLabel }: { saved?: NetworkDef; onSaved: (n: NetworkDef) => void; onDeleted?: () => void; onCancel?: () => void; saveLabel?: string }) {
  const networks = useEntities("networks");
  const profiles = useEntities("profiles");
  const edges = useEdges();
  const settings = useSettings();
  const save = useSaveEntity("networks");
  const remove = useDeleteEntity("networks");
  const guard = usePageDraftGuard();
  const start = React.useMemo(() => valuesOf(saved), [saved]);
  const builtIn = (id: string) => (networks.data ?? []).some((n) => n.system && n.id === id);
  const form = useFormState<NetworkValues, NetworkDef | undefined>({
    initial: start,
    source: saved,
    validate: (v) => validate(v, !saved, builtIn),
    save: async (v, { overwrite, base }) => {
      const body: NetworkDef = { id: saved?.id ?? v.id, name: v.name.trim(), entries: v.entries, system: false };
      await save.mutateAsync(saved ? { id: saved.id, body, base: overwrite ? undefined : base } : { body });
      guard.allowNext();
      onSaved(body);
    },
  });
  const v = form.values;
  const names = useNameAndId(form.set);
  const del = useDelete({
    what: "network",
    name: saved?.name || saved?.id || "",
    consumers: consumersFrom([profiles, edges, settings], () => networkUsers(saved?.id ?? "", profiles.data ?? [], edges.data ?? [], settings.data?.settings)),
    effect: "Nothing names it, so no device, edge or setting changes.",
    none: "Nothing uses it.",
    run: () => remove.mutateAsync(saved?.id ?? ""),
    onDeleted: () => {
      guard.allowNext();
      onDeleted?.();
    },
  });
  return (
    <>
      <FormShell form={form} label={saved ? "Edit network" : "New network"} labels={LABELS} saveLabel={saveLabel ?? (saved ? "Save network" : "Create network")} guard={guard} actions={<FormActions saved={saved} del={del.button} onCancel={onCancel} />}>
        <FormSection title="Basics">
          <Field label="Name" required help="How pickers list the network." {...form.field("name")}>
            {(control) => <Input {...control} value={v.name} onChange={(e) => (saved ? form.set("name", e.target.value) : names.setName(e.target.value))} autoComplete="off" className="max-w-md" />}
          </Field>
          {!saved && <IdField value={v.id} onChange={names.setId} field={form.field("id")} />}
          <Field
            label="Addresses"
            required
            help={`Address ranges (CIDR), single addresses and MAC addresses, up to ${MAX_ENTRIES}. A MAC address matches only on an edge that sees the device on its own network, and only where devices are matched by MAC (a profile's admitted sources); the firewall and Settings use the addresses.`}
            {...form.field("entries")}
          >
            {(control) => <AddressListInput {...control} macs value={v.entries} onChange={(x) => form.set("entries", x)} />}
          </Field>
        </FormSection>
        <Impact saved={saved} />
      </FormShell>
      {del.dialogs}
    </>
  );
}

const CRUMB = { label: "Networks", to: "/networks" } as const;

export function NewNetworkPage() {
  const navigate = useNavigate();
  return (
    <div className="space-y-4">
      <PageHeader title="New network" crumbs={[CRUMB, { label: "New network" }]} description="A named set of address ranges and MAC addresses. Profiles, edges and Settings refer to it by name, so a change here reaches all of them." />
      <NetworkForm onSaved={(n) => void navigate({ to: "/networks/$networkId", params: { networkId: n.id } })} />
    </div>
  );
}

/** A built-in network: what it holds, read-only. */
function BuiltIn({ network }: { network: NetworkDef }) {
  return (
    <Panel title="Addresses" description="Built in: Picket defines it, and it can't be changed or deleted.">
      <ul className="flex flex-wrap gap-1" aria-label={`Addresses of ${network.name}`}>
        {network.entries.map((e) => (
          <li key={e} className="rounded bg-secondary px-1.5 py-0.5 text-caption">
            <Mono>{e}</Mono>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

export function NetworkPage() {
  const { networkId = "" } = useParams({ strict: false });
  const navigate = useNavigate();
  const network = useEntity("networks", networkId);
  const profiles = useEntities("profiles");
  const edges = useEdges();
  const settings = useSettings();
  const n = network.data;
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span>
            Network <SafeText>{n?.name || networkId}</SafeText>
          </span>
        }
        crumbs={[CRUMB, { label: <SafeText>{n?.name || networkId}</SafeText> }]}
        badges={
          n && (
            <PairBadges label="This network">
              <PairBadge k="Entries">{n.entries.length}</PairBadge>
              {n.system && <PairBadge k="Kind">Built in</PairBadge>}
              <PairBadge k="Id" mono>
                {n.id}
              </PairBadge>
            </PairBadges>
          )
        }
        description="A named set of address ranges and MAC addresses that profiles, edges and Settings refer to."
      />
      <Panel title="What uses it" description="Profiles that admit it, edges whose firewall names it, and Settings' allow lists.">
        <UsedBy label="What uses it" consumers={consumersFrom([profiles, edges, settings], () => networkUsers(networkId, profiles.data ?? [], edges.data ?? [], settings.data?.settings))} none="Nothing uses it, so it changes nothing yet." />
      </Panel>
      <QueryView query={network} what="The network" rows={4}>
        {(saved) => (saved.system ? <BuiltIn network={saved} /> : <NetworkForm key={saved.id} saved={saved} onSaved={() => undefined} onDeleted={() => void navigate({ to: "/networks" })} />)}
      </QueryView>
      <Explain>
        All networks are listed on{" "}
        <Link to="/networks" className="underline underline-offset-2">
          Networks
        </Link>
        .
      </Explain>
    </div>
  );
}
