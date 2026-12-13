import { inventoryKey } from "./search";
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { useEntities } from "@/api/queries";
import type { GroupRow, NetworkRow, ProfileBinding } from "@/api/schema";
import { errorMessage } from "@/api/errors";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { DetailSheet } from "@/components/patterns/detail-sheet";
import { Field } from "@/components/patterns/field";
import { Empty, Panel } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { DnsAccess, EdgeName, InventoryHeader, useControllerStatus, useScope } from "./shared";
import { ControllerWrite, useGroups } from "./memberships";

type Row = NetworkRow | GroupRow;
const keyOf = (row: Row) => inventoryKey(row.edge, row.site, "kind" in row ? row.kind : "network", row.id);
const kindLabel = (r: Row) => "kind" in r ? r.kind === "device_tag" ? "Device tag" : "Client group" : "Network";

export function SiteNetworksPage() {
  const { edge, record, change } = useScope();
  const networks = useQuery({
    queryKey: ["unifi", "networks", edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/networks", { signal, params: { query: { edge } } })),
  });
  const groups = useGroups(edge);
  const current = [...(networks.data ?? []), ...(groups.data ?? [])].find((row) => keyOf(row) === record);
  const columns: Column<Row>[] = [
    { id: "name", header: "Name", priority: "primary", sort: (a, b) => a.name.localeCompare(b.name), cell: (row) => (
      <div>
        <button type="button" className="font-medium underline underline-offset-2" onClick={() => change(edge, keyOf(row))}><SafeText>{row.name}</SafeText></button>
        <div className="text-caption"><EdgeName edge={row.edge} /> · <SafeText>{row.site}</SafeText></div>
        {row.warnings.map((w) => <div key={w.code} className="text-small text-attention-foreground"><SafeText>{w.detail}</SafeText></div>)}
      </div>
    ) },
    { id: "profile", header: "DNS profile", priority: "status", cell: (r) => <SafeText>{r.profile ?? ("kind" in r ? "Unmapped" : "Blocked")}</SafeText> },
    { id: "type", header: "Scope", priority: "detail", cell: (r) => "kind" in r ? `${kindLabel(r)} · ${r.members} members` : <SafeText>{[r.vlan != null && `VLAN ${r.vlan}`, ...r.subnets].filter(Boolean).join(" · ")}</SafeText> },
  ];
  return (
    <div className="space-y-4">
      <InventoryHeader title="Networks" description="Networks start blocked. An explicit group can still grant access. Infrastructure uses device tags." />
      <Panel title="Network defaults">
        <QueryView query={networks} what="Networks">
          {(rows) => <CollectionTable<Row> label="Network defaults" rows={rows} rowKey={keyOf} rowLabel={(r) => r.name}
            columns={[...columns, { id: "extra", header: "Additional DoH / DoT", priority: "detail", cell: (r) => "additional_profiles" in r && <SafeText>{r.additional_profiles.join(", ") || "None"}</SafeText> }]}
            empty={<Empty title="No networks reported" />} />}
        </QueryView>
      </Panel>
      <Panel title="Client groups and device tags" description="Choose an existing object to associate its stable ID with a shared profile.">
        <CreateGroup edge={edge} />
        <QueryView query={groups} what="Groups and tags">
          {(rows) => <CollectionTable<Row> label="Groups and tags" rows={rows} rowKey={keyOf} rowLabel={(r) => r.name} columns={columns} empty={<Empty title="No groups or tags reported" />} />}
        </QueryView>
      </Panel>
      <DetailSheet open={!!current} title={current?.name ?? "Assignment"} onClose={() => change(edge)}>
        {current && <BindingEditor key={keyOf(current)} row={current} close={() => change(edge)} />}
      </DetailSheet>
    </div>
  );
}

function BindingEditor({ row, close }: { row: Row; close: () => void }) {
  const profiles = useEntities("profiles");
  const qc = useQueryClient();
  const [profile, setProfile] = React.useState(row.profile);
  const [additional, setAdditional] = React.useState("additional_profiles" in row ? row.additional_profiles : []);
  const kind = "kind" in row ? row.kind : "network";
  const draft: ProfileBinding = {
    id: row.binding_id ?? "", edge: row.edge, site: row.site, kind, object: row.id, profile, additional_profiles: additional,
  };
  const remove = kind !== "network" && !profile;
  const preview = useMutation({
    mutationFn: () => unwrap(client.POST("/api/ui/v1/unifi/preview", { body: remove ? { delete: [draft.id] } : { upsert: [draft] } })),
  });
  const save = useMutation({
    mutationFn: async () => {
      const params = { path: { id: draft.id } };
      if (remove) await unwrap(client.DELETE("/api/ui/v1/unifi/bindings/{id}", { params }));
      else if (draft.id) await unwrap(client.PUT("/api/ui/v1/unifi/bindings/{id}", { params, body: draft }));
      else await unwrap(client.POST("/api/ui/v1/unifi/bindings", { body: draft }));
    },
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["unifi"] });
      close();
    },
  });
  const busy = save.isPending || preview.isPending;
  return (
    <div className="space-y-4">
      <p>{kindLabel(row)} · <EdgeName edge={row.edge} /> · <SafeText>{row.site}</SafeText></p>
      <p className="text-small">Object ID <SafeText mono>{row.id}</SafeText></p>
      <Field label="DNS profile">
        {(control) => <IdSelect {...control} nullable noneLabel={kind === "network" ? "Blocked" : "Unmapped"} disabled={busy}
          value={profile} options={(profiles.data ?? []).map((p) => ({ value: p.id!, label: p.name || p.id }))}
          onChange={(value) => { setProfile(value); setAdditional(value ? additional.filter((id) => id !== value) : []); preview.reset(); }} />}
      </Field>
      {kind === "network" && profile && (
        <fieldset disabled={busy} className="space-y-2">
          <legend className="font-medium">Additional named DoH / DoT profiles</legend>
          {profiles.data?.filter((p) => p.id !== profile).map((p) => (
            <label className="flex gap-2" key={p.id}>
              <input type="checkbox" checked={additional.includes(p.id!)} onChange={(e) => {
                setAdditional(e.target.checked ? [...additional, p.id!] : additional.filter((id) => id !== p.id));
                preview.reset();
              }} />
              <SafeText>{p.name || p.id}</SafeText>
            </label>
          ))}
        </fieldset>
      )}
      {(profiles.error || preview.error || save.error) && <p role="alert">{errorMessage(profiles.error ?? preview.error ?? save.error)}</p>}
      <Button variant="outline" disabled={busy || !profiles.data || (remove && !draft.id)} onClick={() => preview.mutate()}>Preview assignment</Button>
      {preview.data && (
        <div className="space-y-3" aria-live="polite">
          <p>Edges affected · <SafeText>{preview.data.edges.join(", ") || "None"}</SafeText></p>
          {preview.data.errors.map((e) => <p key={e.code} role="alert"><SafeText>{e.detail}</SafeText></p>)}
          {preview.data.changes.length === 0 && <p>No known devices change access.</p>}
          {preview.data.changes.map((c) => (
            <div className="rounded-md border p-3" key={inventoryKey(c.edge, c.subject, c.mac)}>
              <SafeText>{c.name}</SafeText> · <EdgeName edge={c.edge} />
              <div className="grid grid-cols-2 gap-3">
                <div>Before<DnsAccess policy={c.before} /></div>
                <div>After<DnsAccess policy={c.after} /></div>
              </div>
            </div>
          ))}
          <Button disabled={busy || !!preview.data.errors.length} onClick={() => save.mutate()}>{remove ? "Remove assignment" : "Save assignment"}</Button>
        </div>
      )}
    </div>
  );
}

function CreateGroup({ edge }: { edge?: string }) {
  const status = useControllerStatus();
  const profiles = useEntities("profiles");
  const [site, setSite] = React.useState<string | null>(null);
  const [profile, setProfile] = React.useState<string | null>(null);
  const [kind, setKind] = React.useState<"client_group" | "device_tag">("client_group");
  if (!status.data?.controller?.capabilities.writes || status.error) return null;
  const sites = status.data.sites.filter((s) => status.data.edges.some((e) => (!edge || e.edge === edge) && e.site === s.site));
  const current = sites.find((s) => s.site === site)?.site ?? null;
  return (
    <details className="space-y-3 pb-4">
      <summary className="cursor-pointer font-medium">Create a group or tag in UniFi</summary>
      <p className="text-small">The new object belongs to the site. After UniFi verifies it, select it below to assign a profile on each edge.</p>
      <Field label="Site">{(control) => <IdSelect {...control} value={current} onChange={setSite}
        options={sites.map((s) => ({ value: s.site, label: s.name + " (" + s.site + ")" }))} />}</Field>
      <Field label="Object type">{(control) => <IdSelect {...control} value={kind}
        options={[{ value: "client_group", label: "Client group" }, { value: "device_tag", label: "Device tag" }]}
        onChange={(value) => setKind(value === "device_tag" ? "device_tag" : "client_group")} />}</Field>
      <Field label="Profile key">{(control) => <IdSelect {...control} value={profile} onChange={setProfile}
        options={(profiles.data ?? []).map((p) => ({ value: p.id!, label: p.id }))} />}</Field>
      {profiles.error && <p role="alert">{errorMessage(profiles.error)}</p>}
      {profile && current && <ControllerWrite label={"Create Picket:Profile:" + profile} disabled={profiles.isError}
        body={{ site: current, op: { create_group: { kind, profile } } }} />}
    </details>
  );
}
