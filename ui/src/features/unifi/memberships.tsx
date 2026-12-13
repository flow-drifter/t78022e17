import { useControllerStatus } from "@/api/queries";
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { ClientView, DeviceView, WriteBody, WriteView } from "@/api/schema";
import { errorMessage } from "@/api/errors";
import { Confirm } from "@/components/patterns/confirm";
import { Panel } from "@/components/patterns/page";
import { TimeAgo } from "@/components/patterns/time";
import { Field } from "@/components/patterns/field";
import { QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export function useGroups(edge?: string) {
  return useQuery({
    queryKey: ["unifi", "groups", edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/groups", { signal, params: { query: { edge } } })),
  });
}

const WRITE_STATES = {
  requested: "Queued for the designated edge", accepted: "Controller accepted, awaiting readback",
  verified: "Controller verified", failed: "Write failed", expired: "Write expired",
};

function pendingWrite(write: WriteView) {
  return write.state === "requested" || write.state === "accepted"
    || (write.state === "verified" && write.activation.some((e) => !e.active));
}

function WriteStatus({ write }: { write: WriteView }) {
  return (
    <output>
      {WRITE_STATES[write.state]} <SafeText>{write.error?.detail ?? write.error?.code}</SafeText>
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

export function RecentWrites() {
  const writes = useQuery({
    queryKey: ["unifi", "writes"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/writes", { signal })),
    refetchInterval: (q) => q.state.data?.some(pendingWrite) ? 5_000 : 30_000,
  });
  if (writes.error) return <p role="alert">Cannot read recent changes. {errorMessage(writes.error)}</p>;
  if (!writes.data?.length) return null;
  return (
    <Panel title="Recent UniFi changes" description="A verified controller change may still be waiting for an edge to apply it.">
      <ul className="divide-y">
        {writes.data.map((w) => <li key={w.id} className="space-y-1 py-2">
          <SafeText>{w.site}</SafeText> · <SafeText>{operation(w.op)}</SafeText> · <TimeAgo value={w.requested_at} />
          <WriteStatus write={w} />
        </li>)}
      </ul>
    </Panel>
  );
}

export function ControllerWrite({ body, label, disabled, preview }: {
  body: WriteBody; label: string; disabled: boolean; preview?: React.ReactNode;
}) {
  const controller = useControllerStatus();
  const consumers = controller.data?.edges.filter((e) => e.site === body.site).map((e) => e.edge) ?? [];
  const qc = useQueryClient();
  const write = useMutation({
    mutationFn: () => unwrap(client.POST("/api/ui/v1/unifi/writes", { body })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["unifi", "writes"] }),
  });
  const result = useQuery({
    queryKey: ["unifi", "writes"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/writes", { signal })),
    enabled: !!write.data,
    refetchInterval: (query) => {
      const item = query.state.data?.find((w) => w.id === write.data?.id);
      return item && !pendingWrite(item) ? false : 3_000;
    },
  });
  const status = result.data?.find((w) => w.id === write.data?.id) ?? write.data;
  const pending = !!status && pendingWrite(status);
  const blocked = controller.data?.controller?.generation !== body.generation || disabled || pending || write.isPending || !controller.data.writes_enabled || controller.isError;
  React.useEffect(() => {
    if (status?.state === "verified") void qc.invalidateQueries({ queryKey: ["unifi"], predicate: (q) => q.queryKey[1] !== "writes" });
  }, [qc, status?.state, pending]);
  return (
    <div className="space-y-2">
      {blocked ? <Button disabled>{label}</Button> : (
        <Confirm key={JSON.stringify([body, consumers, controller.data?.controller?.updated_at, controller.data?.last_complete_read?.read_id])}
          title={label + "?"} confirmLabel="Send to UniFi" onConfirm={() => write.mutate()}
          description={<div className="space-y-2">
            <p>Changes apply across the UniFi site <SafeText>{body.site}</SafeText>, including other applications.</p>
            <p>Edges using this site · <SafeText>{consumers.join(", ")}</SafeText></p>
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
  const status = useControllerStatus();
  const writable = status.data?.writes_enabled && !status.error;
  const capabilities = status.data?.last_complete_read?.capabilities;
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
    return g.generation === d.generation && g.site === d.site && g.kind === kind && binding ? [{ ...g, profile: binding.profile }] : [];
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
      {clientDevice && (
        <>
          <Field label="Client alias">{(control) => <Input {...control} disabled={!writable} value={alias} onChange={(e) => setAlias(e.target.value)} />}</Field>
          <ControllerWrite disabled={!writable || alias.trim() === (d.name ?? "")} label="Rename in UniFi"
            preview={<p><SafeText>{d.name || d.mac}</SafeText> → <SafeText>{alias.trim() || "Remove alias"}</SafeText></p>} body={{ generation: d.generation, site: d.site, op: { rename_client: { mac: d.mac, name: alias.trim() } } }} />
        </>
      )}
      <QueryView query={groups} what="Memberships">
        {() => (
          <fieldset className="space-y-2" disabled={!canEditMemberships || groups.isError}>
            <legend className="font-medium">{clientDevice ? "Mapped client groups" : "Mapped device tags"}</legend>
            {writable && !canEditMemberships && <p className="text-small">The controller did not report this capability.</p>}
            {mapped.length === 0 && <p className="text-small">Associate a profile under Networks first.</p>}
            {mapped.map((g) => (
              <label key={g.id} className="flex items-center gap-2">
                <input type="checkbox" checked={edits[g.id] ?? member(g.id)} onChange={(e) => setEdits({ ...edits, [g.id]: e.target.checked })} />
                <SafeText>{g.name}</SafeText> → <SafeText>{g.profile}</SafeText>
              </label>
            ))}
            <p className="text-small text-muted-foreground">Unrelated memberships stay unchanged.</p>
            <ControllerWrite disabled={!canEditMemberships || groups.isError || (!changes.add.length && !changes.remove.length)} label="Update membership in UniFi"
              preview={<>
                <p><SafeText>{d.name || d.mac}</SafeText> · <SafeText>{d.mac}</SafeText></p>
                {mapped.filter((g) => changes.add.includes(g.id) || changes.remove.includes(g.id)).map((g) => (
                  <p key={g.id}>{member(g.id) ? "Leave" : "Join"} <SafeText>{g.name}</SafeText> · <SafeText>{g.profile}</SafeText> on <SafeText>{d.edge}</SafeText></p>
                ))}
              </>}
              body={{ generation: d.generation, site: d.site, op: clientDevice ? { set_client_groups: changes } : { set_device_tags: changes } }} />
          </fieldset>
        )}
      </QueryView>
    </div>
  );
}
