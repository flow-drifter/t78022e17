import { useControllerStatus, useEdgeUnifi } from "@/api/queries";
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { ClientView, DeviceView, WriteBody, WriteView } from "@/api/schema";
import { errorMessage } from "@/api/errors";
import { Confirm } from "@/components/patterns/confirm";
import { Panel } from "@/components/patterns/page";
import { TimeAgo } from "@/components/patterns/time";
import { isUniFiDevice } from "./reports";
import { AdditionalProfiles, OwnProfile, useProfileOptions } from "./profile-fields";
import { Field } from "@/components/patterns/field";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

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
      {WRITE_STATES[write.state]} <SafeText>{write.error?.detail ?? write.error?.code}</SafeText>
      {write.state === "verified" && write.activation.map((e) => (
        <span className="block" key={e.edge}><SafeText>{e.edge}</SafeText> · {e.active ? "Active on the edge" : "Awaiting edge activation"}</span>
      ))}
    </output>
  );
}

function operation(op: WriteView["op"]) {
  if ("create_group" in op) return "Create " + op.create_group.name;
  if ("merge_groups" in op) return "Merge duplicates of " + op.merge_groups.name;
  if ("delete_group" in op) return "Delete " + op.delete_group.name;
  if ("rename_client" in op) return "Rename " + op.rename_client.mac;
  if ("rename_device" in op) return "Rename " + op.rename_device.mac;
  if ("remove_member" in op) return "Remove " + op.remove_member.mac + " from a group";
  return "Change profiles of " + op.set_profiles.mac;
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

/** What a client or UniFi device gets of its own, kept in Picket's groups or tags in UniFi. */
export function AccessEditor({ device: d }: Readonly<{ device: (ClientView | DeviceView) & { edge: string; mac: string } }>) {
  const infrastructure = isUniFiDevice(d);
  const { options, error } = useProfileOptions();
  const status = useControllerStatus();
  const unifi = useEdgeUnifi(d.edge);
  const writable = unifi?.writes_enabled && !status.error;
  const capabilities = unifi?.last_complete_read?.capabilities;
  const supported = infrastructure ? capabilities?.tags : capabilities?.groups;
  const conflict = d.profiles.length > 1;
  const saved = { name: d.name ?? "", profile: conflict ? null : d.profiles[0] ?? null, allowed: d.allowed };
  const [draft, setDraft] = React.useState(saved);
  // Keep write receipts visible across refreshes, but never offer to undo
  // an external rename or change of profiles using an old draft.
  const source = JSON.stringify([d.name, d.profiles, d.allowed]);
  const [previous, setPrevious] = React.useState(source);
  if (source !== previous) {
    setPrevious(source);
    setDraft(saved);
  }
  const named = (id: string | null) => options.find((p) => p.id === id)?.name ?? id ?? (infrastructure ? "None (DNS blocked)" : "Use the network’s profile");
  const list = (ids: string[]) => ids.map(named).join(", ") || "None";
  // A profile that is already its own needs no permission beside.
  const allowed = draft.allowed.filter((id) => id !== draft.profile);
  const changed = conflict || draft.profile !== saved.profile || draft.allowed.length !== saved.allowed.length
    || draft.allowed.some((id) => !saved.allowed.includes(id));
  const name = draft.name.trim();
  return (
    <div className="space-y-4">
      {!writable && <p className="text-small">Read only. Controller write permission has not been verified.</p>}
      {writable && !supported && <p className="text-small">The controller did not report this capability.</p>}
      {error && <p role="alert">{errorMessage(error)}</p>}
      {conflict && <p role="alert">In UniFi it has several profiles: <SafeText>{list(d.profiles)}</SafeText>. Ordinary DNS is refused until it has one.</p>}
      <fieldset className="space-y-4" disabled={!writable || !supported}>
        <OwnProfile value={draft.profile} options={options} onChange={(profile) => setDraft({ ...draft, profile })}
          none={named(null)} help="Used for ordinary DNS and requests that name this profile." />
        <AdditionalProfiles options={options.filter((p) => p.id !== draft.profile).map((p) => ({ ...p, checked: allowed.includes(p.id) }))}
          onChange={(id, checked) => setDraft({ ...draft, allowed: checked ? [...allowed, id] : allowed.filter((x) => x !== id) })} />
        <ControllerWrite disabled={!supported || !changed} label="Save profiles"
          preview={<>
            <p><SafeText>{d.name || d.mac}</SafeText> · <SafeText>{d.mac}</SafeText></p>
            <p>Profile · <SafeText>{conflict ? list(d.profiles) : named(saved.profile)}</SafeText> → <SafeText>{named(draft.profile)}</SafeText></p>
            <p>Additional · <SafeText>{list(saved.allowed)}</SafeText> → <SafeText>{list(allowed)}</SafeText></p>
          </>}
          body={{ generation: d.generation, edge: d.edge, op: { set_profiles: { mac: d.mac, profile: draft.profile, allowed } } }} />
      </fieldset>
      <div className="flex flex-wrap items-end gap-2 border-t pt-4">
        <Field className="grow" label={infrastructure ? "Device name" : "Client alias"}>{(control) => <Input {...control} disabled={!writable} value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />}</Field>
        <ControllerWrite disabled={!writable || name === saved.name} label="Rename in UniFi"
          preview={<>
            <p><SafeText>{d.name || d.mac}</SafeText> → <SafeText>{name || (infrastructure ? "Remove name" : "Remove alias")}</SafeText></p>
            {infrastructure && <p>The device will briefly re-provision.</p>}
          </>}
          body={{ generation: d.generation, edge: d.edge, op: infrastructure ? { rename_device: { mac: d.mac, name } } : { rename_client: { mac: d.mac, name } } }} />
      </div>
    </div>
  );
}
