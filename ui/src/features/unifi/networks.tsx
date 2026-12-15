import { Cleanup, MissingPolicy, NetworkPolicyEditor, policySummary, useNetworkPolicies } from "./network-policy";
import { inventoryKey } from "./search";
import * as React from "react";
import { useNavigate, useParams } from "@tanstack/react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { useControllerStatus, useEntities } from "@/api/queries";
import type { BindingChanges, NetworkView, GroupView } from "@/api/schema";
import { ApiError, errorMessage } from "@/api/errors";
import { AssignmentList, EditorPage } from "./listing";
import { CircleHelpIcon, NetworkIcon, TagIcon, UsersIcon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { Field } from "@/components/patterns/field";
import { Empty, Panel } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { formatTime } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { DnsAccess, EdgeName, InventoryHeader, NotListed, useInventoryScope } from "./shared";
import { ControllerWrite, useGroups } from "./memberships";

type Row = (NetworkView | GroupView) & { edge: string; id: string; name: string };
const primary = (row: Row) => row.bindings.find((b) => !b.additional);
const additional = (row: Row) => row.bindings.filter((b) => b.additional);
const offered = (row: Row) => row.bindings.find((b) => !b.additional && b.state === "active");
const keyOf = (row: Row) => inventoryKey(row.edge, "kind" in row ? row.kind : "network", row.id);
function kindLabel(r: Row) {
  if (!("kind" in r)) return "Network";
  return r.kind === "device_tag" ? "Device tag" : "Client group";
}

function Enforcement({ view }: Readonly<{ view?: import("@/api/schema").PolicyRow }>) {
  if (!view) return <span>Unknown</span>;
  if (view.suspended) return <span className="text-attention-foreground">Suspended · {policySummary(view.policy)}</span>;
  const mode = view.policy.destination ?? "off";
  const colour = { off: "text-muted-foreground", monitor: "text-info-foreground", enforce: "text-ok-foreground" };
  const families = view.status?.families ?? [];
  const incomplete = mode !== "off" && (families.length !== 2 || families.some(f => f.destination !== "active"));
  return <>
    <span className={"font-semibold capitalize " + (incomplete ? "text-attention-foreground" : colour[mode])}>{mode}</span>
    {incomplete && <div className="text-caption text-attention-foreground">Coverage unverified</div>}
  </>;
}

function networkDetail(row: NetworkView, full = false) {
  const vlan = row.vlan == null ? "Untagged" : `VLAN ${row.vlan}`;
  return [vlan, ...(full ? row.subnets ?? [] : []), row.ipv6_pd && "Delegated IPv6", row.enabled === false && "Disabled"].filter(Boolean).join(" · ");
}

function entry(row: Row) {
  const group = "kind" in row;
  const Icon = group ? groupIcon(row.kind) : NetworkIcon;
  return {
    key: keyOf(row), edge: row.edge, name: row.name, icon: <Icon className="size-5" aria-hidden />,
    profile: offered(row)?.profile, fallback: group ? "Unmapped" : "Blocked",
    more: additional(row).filter(b => b.state === "active").map(b => b.profile),
    detail: <>
      <SafeText>{group ? kindLabel(row) : networkDetail(row)}</SafeText>
      {row.bindings.map(b => <div key={b.id}>
        {b.state === "controller_changed" && <span>Awaiting confirmation on this controller. </span>}
        {b.renamed && <>Renamed from <SafeText>{b.name_at_bind}</SafeText>. </>}
        {b.misleading_name && <span className="text-attention-foreground">Name conflicts with the bound profile.</span>}
      </div>)}
    </>,
  };
}

function groupIcon(kind: string) {
  return kind === "device_tag" ? TagIcon : UsersIcon;
}

export function SiteNetworksPage() {
  const { edge } = useInventoryScope();
  const { edgeId, kind, object } = useParams({ strict: false });
  const record = edgeId && kind && object ? inventoryKey(edgeId, kind, object) : undefined;
  // An object's page reads its own edge; the list's edge filter is kept only for going back.
  const reads = edgeId ?? edge;
  const navigate = useNavigate();
  const networks = useQuery({
    queryKey: ["unifi", "networks", reads],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/networks", { signal, params: { query: { edge: reads } } })),
  });
  const groups = useGroups(reads);
  const policies = useNetworkPolicies(reads);
  const policyOf = (r: Row) => policies.data?.find((p) => p.generation === r.generation && p.edge === r.edge && p.network === r.id);
  const status = useControllerStatus();
  const assignments = useQuery({
    queryKey: ["unifi", "bindings", reads],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/bindings", { signal, params: { query: { edge: reads } } })),
  });
  const inactive = assignments.data?.filter((b) => b.state !== "active");
  // Each object is of one edge's controller, with that edge's bindings.
  const byEdge = (objects: (NetworkView | GroupView)[]): Row[] => objects.flatMap((obj) => {
    const id = obj.id;
    if (!id || (reads && reads !== obj.edge)) return [];
    return [{ ...obj, id, name: obj.name || id }];
  });
  const networkRows = byEdge(networks.data ?? []);
  const groupRows = byEdge(groups.data ?? []);
  const current = [...networkRows, ...groupRows].find((row) => keyOf(row) === record);
  const policy = current && !("kind" in current) && !policies.isError ? policyOf(current) : undefined;
  const open = (key: string) => {
    const row = [...networkRows, ...groupRows].find((r) => keyOf(r) === key);
    if (row) void navigate({ to: "/networks/$edgeId/$kind/$object", params: { edgeId: row.edge, kind: "kind" in row ? row.kind : "network", object: row.id }, search: { edge } });
  };
  const close = () => void navigate({ to: "/networks", search: { edge } });
  if (current) return <EditorPage title={current.name} back="Networks" close={close} description={<>
    <EdgeName edge={current.edge} /> · {"kind" in current ? kindLabel(current) : networkDetail(current, true)}
  </>}>
    <WaitingAssignments edge={current.edge} />
    <Panel>
      <BindingEditor key={JSON.stringify([current.generation, keyOf(current), current.bindings])} row={current} />
    </Panel>
    {policy && <Panel><NetworkPolicyEditor key={JSON.stringify([policy.generation, keyOf(current), policy.policy, policy.suspended])} view={policy} name={current.name} /></Panel>}
    {policies.error && <p role="alert">Network policies unavailable. {errorMessage(policies.error)}</p>}
  </EditorPage>;
  // An object's path stays on its page while its edge's lists load or fail, so the page never mixes
  // the path's edge with the list's filter.
  if (record) return <EditorPage title={object ?? ""} back="Networks" close={close} description={<EdgeName edge={edgeId ?? ""} />}>
    <QueryView query={networks} what="Networks">{() => <QueryView query={groups} what="Groups and tags">
      {() => <NotListed edge={edgeId ?? ""} title="Not listed">This edge lists no network, client group or device tag with this ID.</NotListed>}
    </QueryView>}</QueryView>
  </EditorPage>;
  return (
    <div className="space-y-4">
      <InventoryHeader title="Networks" description="Clients use the network profile unless a group overrides it. With neither, DNS is blocked." />
      <WaitingAssignments edge={reads} />
      {policies.error && <p role="alert">Network policies unavailable. {errorMessage(policies.error)}</p>}
      {!policies.isError && policies.data?.map((p) => (
        <React.Fragment key={inventoryKey(p.edge, p.network)}>
          {!p.name && (p.policy.redirect && p.policy.redirect !== "off" || p.policy.destination && p.policy.destination !== "off") &&
            <MissingPolicy view={p} />}
          {p.nat.filter((r) => r.state === "cleanup_pending").map((rule) =>
            <Cleanup key={rule.marker ?? rule.key} view={p} rule={rule} />)}
        </React.Fragment>
      ))}
      <QueryView query={status} what="UniFi status">
        {() => <>
      <QueryView query={networks} what="Networks">
        {() => <AssignmentList label="Network defaults" noun="Network" column="Enforcement" open={open}
          entries={networkRows.map(r => ({ ...entry(r), source: <Enforcement view={policies.isError ? undefined : policyOf(r)} /> }))}
          empty={<Empty title="No networks reported" />} />}
      </QueryView>
      <p className="flex items-start gap-2 text-small text-muted-foreground">
        <CircleHelpIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
        Enforcement controls internet connections separately from DNS. Select a network to change either setting.
      </p>
      <div className="flex flex-wrap items-baseline justify-between gap-2 pt-3">
        <h2 className="text-section font-semibold">Client groups and device tags</h2>
        <CreateGroup edge={edge} />
      </div>
      <QueryView query={groups} what="Groups and tags">
        {() => <AssignmentList label="Groups and tags" noun="Group or tag" column="Members" open={open}
          entries={groupRows.map(r => ({ ...entry(r), source: "kind" in r && r.members.length }))}
          empty={<Empty title="No groups or tags reported" />} />}
      </QueryView>
        </>}
      </QueryView>
      {assignments.error && <p role="alert">{errorMessage(assignments.error)}</p>}
      {!!inactive?.length && <Panel title="Inactive assignments" description="A replacement with the same name does not inherit an assignment.">
        {inactive.map((b) => <div key={b.id} className="space-y-2">
          <EdgeName edge={b.edge} /> · <SafeText>{b.name_at_bind}</SafeText> → <SafeText>{b.profile}</SafeText> · {b.state.replaceAll("_", " ")}
          <ChangeBinding change={{ delete: [b.id] }} />
        </div>)}
      </Panel>}

    </div>
  );
}

/** Assignment changes that wait because core holds an edge's configuration (`EdgeStatus.waiting`). */
function WaitingAssignments({ edge }: Readonly<{ edge?: string }>) {
  const status = useControllerStatus();
  return status.data?.edges.map(({ edge: id, name, waiting }) => {
    if (!waiting || (edge && edge !== id)) return null;
    const profiles = `profile${waiting.profiles.length === 1 ? "" : "s"} ${waiting.profiles.join(", ")}`;
    const until = waiting.previous_until && formatTime(waiting.previous_until);
    return <AttentionCallout key={id} item={{
      tone: "attention",
      title: until ? `Assignment changes are waiting on ${escapeControl(name)}` : `Clients assigned to ${profiles} lose DNS on ${escapeControl(name)}`,
      effect: `The edge doesn't have ${profiles} yet. ${escapeControl(waiting.reason)}`,
      next: until
        ? `Core keeps the previous assignments in place until ${until}. If the edge still lacks ${profiles} then, it refuses DNS to clients assigned there.`
        : "Core now sends the current assignments. Other clients keep their DNS.",
    }} />;
  });
}

function BindingEditor({ row }: { row: Row }) {
  const profiles = useEntities("profiles");
  const main = primary(row);
  const extras = additional(row);
  const [profile, setProfile] = React.useState<string | null>(main?.profile ?? null);

  const kind = "kind" in row ? row.kind : "network";
  const base = { generation: row.generation, edge: row.edge, kind, object: row.id } as const;
  const options = (profiles.data ?? []).filter((p) => !extras.some((b) => b.profile === p.id))
    .map((p) => ({ value: p.id ?? "", label: p.name || p.id }));
  const change = profile ? { upsert: [{ ...base, profile, id: main?.id }] } : main && { delete: [main.id] };
  const reconfirm = main?.state === "controller_changed";
  const changed = profile !== (main?.profile ?? null);
  return (
    <div className="space-y-4">
      <p className="text-caption text-muted-foreground">UniFi object ID · <SafeText mono>{row.id}</SafeText></p>
      <Field className="max-w-none sm:grid-cols-[1fr_minmax(12rem,35%)] sm:items-center sm:gap-x-6 sm:[&>div]:block sm:[&_p]:mt-1" label="Profile"
        help={kind === "network" && (profile ? "Used for ordinary DNS and requests that name this profile." : "Only clients with an explicit profile group can use DNS here.")}>
        {(control) => <IdSelect {...control} nullable={!extras.length} noneLabel={kind === "network" ? "Blocked" : "Unmapped"}
          value={profile} options={options} onChange={setProfile} />}
      </Field>
      {profiles.error && <p role="alert">{errorMessage(profiles.error)}</p>}
      {reconfirm && <p role="alert">This assignment came from a different controller connection. Check the object ID before confirming access.</p>}
      {(changed || reconfirm) && change && <ChangeBinding key={JSON.stringify(change)} change={change} />}
      {kind === "network" && !changed && <NamedProfiles row={row} />}
    </div>
  );
}

function NamedProfiles({ row }: Readonly<{ row: Row }>) {
  const profiles = useEntities("profiles");
  const [edits, setEdits] = React.useState<ReadonlyMap<string, boolean>>(new Map());
  const main = primary(row);
  const extras = additional(row);
  const active = main?.state === "active";
  if (!active && !extras.length) return null;
  const names = new Map(extras.map(b => [b.profile, b.profile]));
  for (const p of profiles.data ?? []) {
    if (p.id && p.id !== main?.profile && (active || names.has(p.id))) names.set(p.id, p.name || p.id);
  }
  const options = Array.from(names, ([id, name]) => {
    const binding = extras.find(b => b.profile === id);
    const assigned = binding?.state === "active";
    return { id, name, binding, assigned, checked: edits.get(id) ?? assigned };
  });
  const base = { generation: row.generation, edge: row.edge, kind: "network", object: row.id, additional: true } as const;
  const change = {
    upsert: options.filter(o => o.checked && !o.assigned).map(o => ({ ...base, profile: o.id, id: o.binding?.id })),
    delete: options.flatMap(o => o.assigned && !o.checked && o.binding ? [o.binding.id] : []),
  };
  return <fieldset className="space-y-3 border-t pt-3">
    <h3 className="font-semibold">Additional DoH and DoT profiles</h3>
    <p className="text-small text-muted-foreground">Browsers and apps may request these profiles by name.</p>
    <div className="flex flex-wrap gap-2">
      {options.map(({ id, name, binding, assigned, checked }) =>
        <label key={id} className="inline-flex min-w-0 items-center gap-2 rounded-md border px-3 py-2 text-small has-checked:border-primary/50 has-checked:bg-accent/40">
          <input type="checkbox" className="size-4 shrink-0 accent-primary" checked={checked}
            disabled={!!binding && !assigned && !(active && binding.state === "controller_changed")}
            onChange={(e) => setEdits(new Map(edits).set(id, e.target.checked))} />
          <SafeText>{name}</SafeText>
          {binding && !assigned && <span className="text-attention-foreground">Inactive</span>}
        </label>)}
    </div>
    {!!extras.length && <p className="text-small text-muted-foreground">Remove additional profiles before blocking the network.</p>}
    {!!(change.upsert.length || change.delete.length) && <ChangeBinding key={JSON.stringify(change)} change={change} />}
    {options.map(({ id, name, binding, assigned }) => binding && !assigned && <div key={id} className="space-y-2">
      <p className="text-small"><SafeText>{name}</SafeText> is inactive.{binding.state === "controller_changed" && active && " Select it to confirm it on the replacement controller, or remove it."}</p>
      <ChangeBinding change={{ delete: [binding.id] }} />
    </div>)}
  </fieldset>;
}

/** Previews `change`, then saves all of it or none. */
function ChangeBinding({ change }: Readonly<{ change: BindingChanges }>) {
  const qc = useQueryClient();
  const remove = !change.upsert?.length;
  const status = useControllerStatus();
  const preview = useMutation({
    mutationFn: () => unwrap(client.POST("/api/ui/v1/unifi/preview", { body: change })),
  });
  const save = useMutation({
    mutationFn: async () => {
      // Removing a binding after its edge lost its controller has no inventory.
      const read = preview.data?.edges[0]?.read_id;
      if (read === undefined && !(remove && preview.data?.edges.length === 0)) {
        throw new Error("Preview the assignment before saving.");
      }
      await unwrap(client.POST("/api/ui/v1/unifi/bindings", { params: { query: { read_id: read ?? "" } }, body: change }));
    },
    onError: (error) => {
      if (error instanceof ApiError && ["controller_changed", "snapshot_changed"].includes(error.code)) {
        preview.reset();
        void qc.invalidateQueries({ queryKey: ["unifi"] });
      }
    },
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["unifi"] });
    },
  });
  const busy = save.isPending || preview.isPending;
  // The affected clients may change while this editor stays open. Compare the
  // preview with the offered revision, even during an edge activation delay.
  const stale = preview.data?.edges.some((e) => {
    const current = status.data?.edges.find((edge) => edge.edge === e.edge);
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
  const [chosen, setChosen] = React.useState<string | null>(null);
  const [profile, setProfile] = React.useState<string | null>(null);
  const [kind, setKind] = React.useState<"client_group" | "device_tag">("client_group");
  if (status.error) return null;
  // The edges whose controller takes writes: a group or tag belongs to one edge's controller.
  const writable = (status.data?.edges ?? []).filter((e) => e.writes_enabled && (!edge || e.edge === edge));
  if (!writable.length) return null;
  const current = writable.find((e) => e.edge === (edge ?? chosen));
  const caps = current?.last_complete_read?.capabilities;
  const supported = kind === "client_group" ? caps?.groups : caps?.tags;
  return (
    <details className="space-y-3 text-small open:w-full">
      <summary className="cursor-pointer font-medium text-primary">Create a group or tag in UniFi</summary>
      <p className="text-small">The new object belongs to the edge’s controller. After UniFi verifies it, select it below to assign a profile.</p>
      {!edge && <Field label="Edge">{(control) => <IdSelect {...control} value={current?.edge ?? null} onChange={setChosen}
        options={writable.map((e) => ({ value: e.edge, label: e.name || e.edge }))} />}</Field>}
      <Field label="Object type">{(control) => <IdSelect {...control} value={kind}
        options={[{ value: "client_group", label: "Client group" }, { value: "device_tag", label: "Device tag" }]}
        onChange={(value) => setKind(value === "device_tag" ? "device_tag" : "client_group")} />}</Field>
      <Field label="Profile key">{(control) => <IdSelect {...control} value={profile} onChange={setProfile}
        options={(profiles.data ?? []).map((p) => ({ value: p.id ?? "", label: p.id }))} />}</Field>
      {profiles.error && <p role="alert">{errorMessage(profiles.error)}</p>}
      {current && !supported && <p>The controller did not report support for this object type.</p>}
      {profile && current && <ControllerWrite key={current.edge} label={"Create Picket:Profile:" + profile} disabled={profiles.isError || !supported}
        body={{ generation: current.controller.generation, edge: current.edge, op: { create_group: { kind, name: "Picket:Profile:" + profile } } }} />}
    </details>
  );
}
