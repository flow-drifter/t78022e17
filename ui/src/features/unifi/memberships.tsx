import { useControllerStatus, useEdgeUnifi } from "@/api/queries";
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { ClientView, DeviceView, WriteBody, WriteView } from "@/api/schema";
import { errorMessage } from "@/api/errors";
import { Confirm } from "@/components/patterns/confirm";
import { Panel } from "@/components/patterns/page";
import { TimeAgo } from "@/components/patterns/time";
import { ProfilePill, useProfileNames } from "./listing";
import { IdSelect } from "@/components/patterns/select";
import { Field } from "@/components/patterns/field";
import { QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NEW_KEY, keyRefused } from "./reasons";

export function useGroups(edge?: string) {
  return useQuery({
    queryKey: ["unifi", "groups", edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/groups", { signal, params: { query: { edge } } })),
  });
}

const WRITE_STATES = {
  requested: "Queued for the edge", accepted: "Controller accepted, awaiting readback",
  verified: "Controller verified", failed: "Write failed", expired: "Write expired",
};

function pendingWrite(write: WriteView) {
  return write.state === "requested" || write.state === "accepted"
    || (write.state === "verified" && write.activation.some((e) => !e.active));
}

function WriteStatus({ write }: { write: WriteView }) {
  return (
    <output>
      {WRITE_STATES[write.state]} <SafeText>{write.error?.detail ?? write.error?.code}</SafeText> {keyRefused(write.error) && NEW_KEY}
      {write.state === "verified" && write.activation.map((e) => (
        <span className="block" key={e.edge}><SafeText>{e.edge}</SafeText> · {e.active ? "Active on the edge" : "Awaiting edge activation"}</span>
      ))}
    </output>
  );
}

function operation(op: WriteBody["op"]) {
  if ("create_group" in op) return "Create " + op.create_group.name;
  if ("rename_client" in op) return "Rename " + op.rename_client.mac;
  if ("set_client_groups" in op) return "Update groups for " + op.set_client_groups.mac;
  return "Update tags for " + op.set_device_tags.mac;
}

/** The recent writes to `edge`'s controller. */
export function RecentWrites({ edge }: Readonly<{ edge: string }>) {
  const writes = useQuery({
    queryKey: ["unifi", "writes", edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/writes", { signal, params: { query: { edge } } })),
    refetchInterval: (q) => q.state.data?.some(pendingWrite) ? 5_000 : 30_000,
  });
  if (writes.error) return <p role="alert">Cannot read recent changes. {errorMessage(writes.error)}</p>;
  if (!writes.data?.length) return null;
  return (
    <Panel title="Recent UniFi changes" description="A verified controller change may still be waiting for an edge to apply it.">
      <ul className="divide-y">
        {writes.data.map((w) => <li key={w.id} className="space-y-1 py-2">
          <SafeText>{operation(w.op)}</SafeText> · <TimeAgo value={w.requested_at} />
          <WriteStatus write={w} />
        </li>)}
      </ul>
    </Panel>
  );
}

export function ControllerWrite({ body, label, disabled, preview }: {
  body: WriteBody; label: string; disabled: boolean; preview?: React.ReactNode;
}) {
  const controllers = useControllerStatus();
  const controller = useEdgeUnifi(body.edge);
  const qc = useQueryClient();
  const write = useMutation({
    mutationFn: () => unwrap(client.POST("/api/ui/v1/unifi/writes", { body })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["unifi", "writes"] }),
  });
  const result = useQuery({
    queryKey: ["unifi", "writes", body.edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/writes", { signal, params: { query: { edge: body.edge } } })),
    enabled: !!write.data,
    refetchInterval: (query) => {
      const item = query.state.data?.find((w) => w.id === write.data?.id);
      return item && !pendingWrite(item) ? false : 3_000;
    },
  });
  const status = result.data?.find((w) => w.id === write.data?.id) ?? write.data;
  const pending = !!status && pendingWrite(status);
  const blocked = controller?.controller.generation !== body.generation || disabled || (pending && status.state !== "verified") || write.isPending || !controller.writes_enabled || controllers.isError;
  React.useEffect(() => {
    if (status?.state === "verified") void qc.invalidateQueries({ queryKey: ["unifi"], predicate: (q) => q.queryKey[1] !== "writes" });
  }, [qc, status?.state, pending]);
  return (
    <div className="space-y-2">
      {blocked ? <Button disabled>{label}</Button> : (
        <Confirm key={JSON.stringify([body, controller.controller.updated_at, controller.last_complete_read?.read_id])}
          title={label + "?"} confirmLabel="Send to UniFi" onConfirm={() => write.mutate()}
          description={<div className="space-y-2">
            <p>Changes apply on the UniFi controller of edge <SafeText>{body.edge}</SafeText>, including other applications that use it.</p>
            {preview}
          </div>}>
          <Button>{label}</Button>
        </Confirm>
      )}
      {(write.error || result.error) && <p role="alert">{errorMessage(write.error ?? result.error)}</p>}
      {status && <WriteStatus write={status} />}
    </div>
  );
}

export function MembershipEditor({ device: d }: { device: (ClientView | DeviceView) & { edge: string; mac: string } }) {
  const clientDevice = !("tags" in d);
  const memberships = clientDevice ? d.groups ?? [] : d.tags;
  const groups = useGroups(d.edge);
  const names = useProfileNames();
  const status = useControllerStatus();
  const unifi = useEdgeUnifi(d.edge);
  const writable = unifi?.writes_enabled && !status.error;
  const capabilities = unifi?.last_complete_read?.capabilities;
  const canEditMemberships = writable && (clientDevice ? capabilities?.groups : capabilities?.tags);
  const [alias, setAlias] = React.useState(d.name ?? "");
  const [edits, setEdits] = React.useState<Record<string, boolean>>({});
  // Keep write receipts visible across refreshes, but never offer to undo
  // an external rename or membership change using an old draft.
  const source = JSON.stringify([d.name, [...memberships].sort((a, b) => a.localeCompare(b))]);
  const [previous, setPrevious] = React.useState(source);
  if (source !== previous) {
    setPrevious(source);
    setAlias(d.name ?? "");
    setEdits({});
  }
  const kind = clientDevice ? "client_group" : "device_tag";
  const mapped = groups.data?.flatMap((g) => {
    const binding = g.bindings.find((b) => b.edge === d.edge && b.state === "active");
    return g.generation === d.generation && g.edge === d.edge && g.kind === kind && binding ? [{ ...g, profile: binding.profile }] : [];
  }) ?? [];
  const member = (id: string) => memberships.includes(id);
  const changes = {
    mac: d.mac,
    add: mapped.filter((g) => edits[g.id] === true && !member(g.id)).map((g) => g.id),
    remove: mapped.filter((g) => edits[g.id] === false && member(g.id)).map((g) => g.id),
  };
  return (
    <div className="space-y-4">
      {!writable && <p className="text-small">Read only. Controller write permission has not been verified.</p>}
      <QueryView query={groups} what="Memberships">
        {() => (
          <fieldset className="space-y-2" disabled={!canEditMemberships || groups.isError}>
            <legend className="text-section font-semibold">{clientDevice ? "UniFi client groups" : "UniFi device tags"}</legend>
            <p className="text-small text-muted-foreground">{clientDevice
              ? "Groups on this edge’s UniFi controller that Networks maps to a profile. A device in mapped groups gets their profile instead of its network’s. Groups with different profiles conflict: the network’s profile applies if it is one of them, otherwise ordinary DNS is refused."
              : "Tags on this edge’s UniFi controller that Networks maps to a profile. A device’s mapped tags must all map to one profile, otherwise its DNS is refused."}</p>
            {writable && !canEditMemberships && <p className="text-small">The controller did not report this capability.</p>}
            {mapped.length === 0 && <p className="text-small">Associate a profile under Networks first.</p>}
            {!!mapped.length && <MembershipChoices groups={mapped} clientDevice={clientDevice}
              selected={mapped.filter(g => edits[g.id] ?? member(g.id)).map(g => g.id)}
              multiple={mapped.filter(g => member(g.id)).length > 1}
              change={ids => setEdits(Object.fromEntries(mapped.map(g => [g.id, ids.includes(g.id)])))} />}
            <p className="text-small text-muted-foreground">Unrelated memberships stay unchanged.</p>
            <ControllerWrite disabled={!canEditMemberships || groups.isError || (!changes.add.length && !changes.remove.length)} label="Update membership in UniFi"
              preview={<>
                <p><SafeText>{d.name || d.mac}</SafeText> · <SafeText>{d.mac}</SafeText></p>
                {mapped.filter((g) => changes.add.includes(g.id) || changes.remove.includes(g.id)).map((g) => (
                  <p key={g.id}>{member(g.id) ? "Leave" : "Join"} <SafeText>{g.name}</SafeText> · <SafeText>{names.get(g.profile) || g.profile}</SafeText> on <SafeText>{d.edge}</SafeText></p>
                ))}
              </>}
              body={{ generation: d.generation, edge: d.edge, op: clientDevice ? { set_client_groups: changes } : { set_device_tags: changes } }} />
          </fieldset>
        )}
      </QueryView>
      {clientDevice && (
        <div className="flex flex-wrap items-end gap-2 border-t pt-4">
          <Field className="grow" label="Client alias">{(control) => <Input {...control} disabled={!writable} value={alias} onChange={(e) => setAlias(e.target.value)} />}</Field>
          <ControllerWrite disabled={!writable || alias.trim() === (d.name ?? "")} label="Rename in UniFi"
            preview={<p><SafeText>{d.name || d.mac}</SafeText> → <SafeText>{alias.trim() || "Remove alias"}</SafeText></p>} body={{ generation: d.generation, edge: d.edge, op: { rename_client: { mac: d.mac, name: alias.trim() } } }} />
        </div>
      )}
    </div>
  );
}

function MembershipChoices({ groups, clientDevice, selected, multiple, change }: Readonly<{
  groups: { id: string; name?: string | null; profile: string }[];
  clientDevice: boolean; selected: string[]; multiple: boolean; change: (ids: string[]) => void;
}>) {
  const names = useProfileNames();
  return clientDevice || multiple ? <div className="flex flex-wrap gap-2">
      {groups.map(g => <label key={g.id} className="flex min-w-0 items-center gap-2 rounded-md border px-3 py-2 text-small has-checked:border-primary/50 has-checked:bg-accent/40">
        <input type="checkbox" className="size-4 shrink-0 accent-primary" checked={selected.includes(g.id)}
          onChange={e => change(e.target.checked ? [...selected, g.id] : selected.filter(id => id !== g.id))} />
        <SafeText>{g.name || g.id}</SafeText>
        <ProfilePill id={g.profile} />
      </label>)}
    </div> : <Field label="Device tag">
      {control => <IdSelect {...control} nullable noneLabel="No mapped tag" value={selected[0]} onChange={id => change(id ? [id] : [])}
        options={groups.map(g => ({ value: g.id, label: (g.name || g.id) + " · " + (names.get(g.profile) || g.profile) }))} />}
    </Field>;
}
