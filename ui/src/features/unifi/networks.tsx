import { Cleanup, MissingPolicy, NetworkPolicyEditor, policySummary, useNetworkPolicies } from "./network-policy";
import { inventoryKey } from "./search";
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { useControllerStatus, useEntities } from "@/api/queries";
import type { BindingBody, NetworkView, GroupView } from "@/api/schema";
import { ApiError, errorMessage } from "@/api/errors";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { DetailSheet } from "@/components/patterns/detail-sheet";
import { Field } from "@/components/patterns/field";
import { Empty, Panel } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { DnsAccess, EdgeName, InventoryHeader, useScope } from "./shared";
import { ControllerWrite, useGroups } from "./memberships";

type Row = (NetworkView | GroupView) & { edge: string; id: string; name: string };
const primary = (row: Row) => row.bindings.find((b) => !b.additional);
const additional = (row: Row) => row.bindings.filter((b) => b.additional);
const offered = (row: Row) => row.bindings.find((b) => !b.additional && b.state === "active");
const keyOf = (row: Row) => inventoryKey(row.edge, row.site, "kind" in row ? row.kind : "network", row.id);
function kindLabel(r: Row) {
  if (!("kind" in r)) return "Network";
  return r.kind === "device_tag" ? "Device tag" : "Client group";
}

function assignmentColumns(edge: string | undefined, change: ReturnType<typeof useScope>["change"]): Column<Row>[] {
  return [
    { id: "name", header: "Name", priority: "primary", sort: (a, b) => a.name.localeCompare(b.name), cell: (row) => (
      <div>
        <button type="button" className="font-medium underline underline-offset-2" onClick={() => change(edge, keyOf(row))}><SafeText>{row.name}</SafeText></button>
        <div className="text-caption"><EdgeName edge={row.edge} /> · <SafeText>{row.site}</SafeText></div>
        {row.bindings.map((b) => <div key={b.id} className="text-small">
          {b.state === "controller_changed" && <span>Awaiting confirmation on this controller. </span>}
          {b.renamed && <>Renamed from <SafeText>{b.name_at_bind}</SafeText>. </>}
          {b.misleading_name && <span className="text-attention-foreground">Name conflicts with the bound profile.</span>}
        </div>)}
      </div>
    ) },
    { id: "profile", header: "DNS profile", priority: "status", cell: (r) => <SafeText>{offered(r)?.profile ?? ("kind" in r ? "Unmapped" : "Blocked")}</SafeText> },
    { id: "type", header: "Scope", priority: "detail", cell: (r) => "kind" in r ? `${kindLabel(r)} · ${r.members.length} members` : <SafeText>{[r.vlan != null && `VLAN ${r.vlan}`, ...(r.subnets ?? []), r.ipv6_pd && "Delegated IPv6"].filter(Boolean).join(" · ")}</SafeText> },
  ];
}

function networkColumns(columns: Column<Row>[], policyOf: (row: Row) => import("@/api/schema").PolicyRow | undefined, unavailable: boolean): Column<Row>[] {
  return [...columns,
              { id: "policy", header: "Redirection · destinations", priority: "detail", cell: (r) => {
                const view = policyOf(r);
                if (!view || unavailable) return "Unknown";
                return view.suspended ? <span className="text-attention-foreground">Suspended · {policySummary(view.policy)}</span> : policySummary(view.policy);
              } },
              { id: "extra", header: "Additional DoH / DoT", priority: "detail", cell: (r) => <SafeText>{additional(r).filter((b) => b.state === "active").map((b) => b.profile).join(", ") || "None"}</SafeText> }];
}

export function SiteNetworksPage() {
  const { edge, record, change } = useScope();
  const networks = useQuery({
    queryKey: ["unifi", "networks", edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/networks", { signal, params: { query: { edge } } })),
  });
  const groups = useGroups(edge);
  const policies = useNetworkPolicies(edge);
  const policyOf = (r: Row) => policies.data?.find((p) => p.generation === r.generation && p.edge === r.edge && p.site === r.site && p.network === r.id);
  const status = useControllerStatus();
  const assignments = useQuery({
    queryKey: ["unifi", "bindings", edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/bindings", { signal, params: { query: { edge } } })),
  });
  const inactive = assignments.data?.filter((b) => b.state !== "active");
  const byEdge = (objects: (NetworkView | GroupView)[]): Row[] => objects.flatMap((obj) => {
    const id = obj.id;
    if (!id) return [];
    return (status.data?.edges ?? []).filter((e) => e.site === obj.site && (!edge || edge === e.edge))
      .map((e) => ({ ...obj, edge: e.edge, id, name: obj.name || id, bindings: obj.bindings.filter((b) => b.edge === e.edge) }));
  });
  const networkRows = byEdge(networks.data ?? []);
  const groupRows = byEdge(groups.data ?? []);
  const current = [...networkRows, ...groupRows].find((row) => keyOf(row) === record);
  const policy = current && !("kind" in current) && !policies.isError ? policyOf(current) : undefined;
  const columns = assignmentColumns(edge, change);
  return (
    <div className="space-y-4">
      <InventoryHeader title="Networks" description="Networks start blocked. An explicit group can still grant access. Infrastructure uses device tags." />
      {policies.error && <p role="alert">Network policies unavailable. {errorMessage(policies.error)}</p>}
      {!policies.isError && policies.data?.map((p) => (
        <React.Fragment key={inventoryKey(p.edge, p.site, p.network)}>
          {!p.name && (p.policy.redirect && p.policy.redirect !== "off" || p.policy.destination && p.policy.destination !== "off") &&
            <MissingPolicy view={p} />}
          {p.nat.filter((r) => r.state === "cleanup_pending").map((rule) =>
            <Cleanup key={rule.marker ?? rule.key} view={p} rule={rule} />)}
        </React.Fragment>
      ))}
      <QueryView query={status} what="UniFi status">
        {() => <>
      <Panel title="Network defaults">
        <QueryView query={networks} what="Networks">
          {() => <CollectionTable<Row> label="Network defaults" rows={networkRows} rowKey={keyOf} rowLabel={(r) => r.name}
            columns={networkColumns(columns, policyOf, policies.isError)}
            empty={<Empty title="No networks reported" />} />}
        </QueryView>
      </Panel>
      <Panel title="Client groups and device tags" description="Choose an existing object to associate its stable ID with a shared profile.">
        <CreateGroup key={status.data?.controller?.generation} edge={edge} />
        <QueryView query={groups} what="Groups and tags">
          {() => <CollectionTable<Row> label="Groups and tags" rows={groupRows} rowKey={keyOf} rowLabel={(r) => r.name} columns={columns} empty={<Empty title="No groups or tags reported" />} />}
        </QueryView>
      </Panel>
        </>}
      </QueryView>
      {assignments.error && <p role="alert">{errorMessage(assignments.error)}</p>}
      {!!inactive?.length && <Panel title="Inactive assignments" description="A replacement with the same name does not inherit an assignment.">
        {inactive.map((b) => <div key={b.id} className="space-y-2">
          <EdgeName edge={b.edge} /> · <SafeText>{b.site}</SafeText> · <SafeText>{b.name_at_bind}</SafeText> → <SafeText>{b.profile}</SafeText> · {b.state.replaceAll("_", " ")}
          <ChangeBinding change={{ remove: b.id }} />
        </div>)}
      </Panel>}
      <DetailSheet open={!!current} title={current?.name ?? "Assignment"} onClose={() => change(edge)}>
        {current && <BindingEditor key={JSON.stringify([current.generation, keyOf(current), current.bindings])} row={current} close={() => change(edge)} />}
        {policy && current && <NetworkPolicyEditor key={JSON.stringify([policy.generation, keyOf(current), policy.policy, policy.suspended])} view={policy} name={current.name} />}
      </DetailSheet>
    </div>
  );
}

function BindingEditor({ row, close }: { row: Row; close: () => void }) {
  const profiles = useEntities("profiles");
  const main = primary(row);
  const extras = additional(row);
  const [profile, setProfile] = React.useState<string | null>(main?.profile ?? null);
  const [tag, setTag] = React.useState(main?.ctag ?? "");
  const [extra, setExtra] = React.useState<string | null>(null);
  const kind = "kind" in row ? row.kind : "network";
  const base = { generation: row.generation, site: row.site, edge: row.edge, kind, object: row.id } as const;
  const options = (profiles.data ?? []).filter((p) => !extras.some((b) => b.profile === p.id))
    .map((p) => ({ value: p.id ?? "", label: p.name || p.id }));
  const change = profile ? { upsert: { ...base, profile, ctag: tag || null, id: main?.id } } : main && { remove: main.id };
  const reconfirm = main?.state === "controller_changed";
  const changed = profile !== (main?.profile ?? null) || tag !== (main?.ctag ?? "");
  return (
    <div className="space-y-4">
      <p>{kindLabel(row)} · <EdgeName edge={row.edge} /> · <SafeText>{row.site}</SafeText></p>
      <p className="text-small">Object ID <SafeText mono>{row.id}</SafeText></p>
      <Field label="DNS profile">
        {(control) => <IdSelect {...control} nullable={!extras.length} noneLabel={kind === "network" ? "Blocked" : "Unmapped"}
          value={profile} options={options} onChange={setProfile} />}
      </Field>
      {kind !== "network" && profile && <Field label="Policy tag ($ctag)" help="Use a stable rule tag independent of the display name.">
        {(c) => <Input {...c} maxLength={64} value={tag} onChange={(e) => setTag(e.target.value)} />}
      </Field>}
      {profiles.error && <p role="alert">{errorMessage(profiles.error)}</p>}
      {reconfirm && <p role="alert">This assignment came from a different controller connection. Check the site and object ID before confirming access.</p>}
      {(changed || reconfirm) && change && <ChangeBinding key={JSON.stringify(change)} change={change} close={close} />}
      {kind === "network" && (extras.length > 0 || (main?.state === "active" && !changed)) && <>
        <h3 className="font-medium">Additional named DoH / DoT profiles</h3>
        {!!extras.length && <p className="text-small">Remove these before blocking the network.</p>}
        {extras.map((b) => <div key={b.id}>
          <SafeText>{b.profile}</SafeText>
          {b.state === "controller_changed" && main?.state === "active" && !changed && <>
            <p>This named profile needs confirmation on the replacement controller.</p>
            <ChangeBinding change={{ upsert: { ...base, profile: b.profile, id: b.id, additional: true } }} close={close} />
          </>}
          <ChangeBinding change={{ remove: b.id }} close={close} />
        </div>)}
        {main?.state === "active" && !changed && <>
        <Field label="Add a named profile">
          {(c) => <IdSelect {...c} nullable value={extra} options={options.filter((p) => p.value !== profile)} onChange={setExtra} />}
        </Field>
        {extra && <ChangeBinding key={extra} change={{ upsert: { ...base, profile: extra, additional: true } }} close={close} />}
        </>}
      </>}
    </div>
  );
}

type Change = { remove: string } | { upsert: BindingBody };

function ChangeBinding({ change, close }: { change: Change; close?: () => void }) {
  const qc = useQueryClient();
  const remove = "remove" in change;
  const status = useControllerStatus();
  const preview = useMutation({
    mutationFn: () => unwrap(client.POST("/api/ui/v1/unifi/preview", {
      body: remove ? { delete: [change.remove] } : { upsert: [change.upsert] },
    })),
  });
  const save = useMutation({
    mutationFn: async () => {
      if (remove) {
        await unwrap(client.DELETE("/api/ui/v1/unifi/bindings/{id}", { params: { path: { id: change.remove } } }));
      } else {
        const { id, generation, site, profile, ctag } = change.upsert;
        if (id) await unwrap(client.PUT("/api/ui/v1/unifi/bindings/{id}", { params: { path: { id } }, body: { generation, site, profile, ctag } }));
        else await unwrap(client.POST("/api/ui/v1/unifi/bindings", { body: change.upsert }));
      }
    },
    onError: (error) => {
      if (error instanceof ApiError && ["controller_changed", "snapshot_changed"].includes(error.code)) {
        preview.reset();
        void qc.invalidateQueries({ queryKey: ["unifi"] });
      }
    },
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["unifi"] });
      close?.();
    },
  });
  const busy = save.isPending || preview.isPending;
  // The affected clients may change while this sheet stays open. Compare the
  // preview with the offered revision, even during an edge activation delay.
  const stale = preview.data?.edges.some((e) => {
    const current = status.data?.edges.find((edge) => edge.edge === e.edge && edge.site === e.site);
    return (current?.assignment ?? null) !== (e.before ?? null);
  });
  return (
    <div className="space-y-3">
      {(preview.error || save.error) && <p role="alert">{errorMessage(preview.error ?? save.error)}</p>}
      <Button variant="outline" disabled={busy} onClick={() => { void status.refetch(); preview.mutate(); }}>{remove ? "Preview removal" : "Preview assignment"}</Button>
      {stale && <p role="alert">The assignment has changed. Preview again before saving.</p>}
      {preview.data && !stale && <div aria-live="polite" className="space-y-3">
        {preview.data.edges.map((e) => <div key={e.edge}>
          <EdgeName edge={e.edge} />
          {!e.changes.length && <p>No known devices change access.</p>}
          {e.changes.map((c) => <div className="rounded-md border p-3" key={inventoryKey(c.kind, c.id)}>
            <SafeText>{c.name || c.id}</SafeText>
            <div className="grid grid-cols-2 gap-3">
              <div>Before<DnsAccess policy={c.before} /></div>
              <div>After<DnsAccess policy={c.after} /></div>
            </div>
          </div>)}
          {e.truncated && <p role="alert">Only the first changes are shown.</p>}
        </div>)}
        <Button disabled={busy || status.isError || status.isFetching} onClick={() => save.mutate()}>{remove ? "Remove assignment" : "Save assignment"}</Button>
      </div>}
    </div>
  );
}

function CreateGroup({ edge }: { edge?: string }) {
  const status = useControllerStatus();
  const profiles = useEntities("profiles");
  const [site, setSite] = React.useState<string | null>(null);
  const [profile, setProfile] = React.useState<string | null>(null);
  const [kind, setKind] = React.useState<"client_group" | "device_tag">("client_group");
  if (!status.data?.writes_enabled || !status.data.controller || status.error) return null;
  const caps = status.data.last_complete_read?.capabilities;
  const supported = kind === "client_group" ? caps?.groups : caps?.tags;
  const sites = status.data.sites.filter((s) => status.data.edges.some((e) => (!edge || e.edge === edge) && e.site === s.id));
  const current = sites.find((s) => s.id === site)?.id ?? null;
  return (
    <details className="space-y-3 pb-4">
      <summary className="cursor-pointer font-medium">Create a group or tag in UniFi</summary>
      <p className="text-small">The new object belongs to the site. After UniFi verifies it, select it below to assign a profile on each edge.</p>
      <Field label="Site">{(control) => <IdSelect {...control} value={current} onChange={setSite}
        options={sites.map((s) => ({ value: s.id, label: (s.desc ?? s.name ?? s.id) + " (" + s.id + ")" }))} />}</Field>
      <Field label="Object type">{(control) => <IdSelect {...control} value={kind}
        options={[{ value: "client_group", label: "Client group" }, { value: "device_tag", label: "Device tag" }]}
        onChange={(value) => setKind(value === "device_tag" ? "device_tag" : "client_group")} />}</Field>
      <Field label="Profile key">{(control) => <IdSelect {...control} value={profile} onChange={setProfile}
        options={(profiles.data ?? []).map((p) => ({ value: p.id ?? "", label: p.id }))} />}</Field>
      {profiles.error && <p role="alert">{errorMessage(profiles.error)}</p>}
      {!supported && <p>The controller did not report support for this object type.</p>}
      {profile && current && <ControllerWrite label={"Create Picket:Profile:" + profile} disabled={profiles.isError || !supported}
        body={{ generation: status.data.controller.generation, site: current, op: { create_group: { kind, name: "Picket:Profile:" + profile } } }} />}
    </details>
  );
}
