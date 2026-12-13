import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { ClientView, DeviceView, WriteBody, WriteView } from "@/api/schema";
import { errorMessage } from "@/api/errors";
import { Field } from "@/components/patterns/field";
import { QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useControllerStatus } from "./shared";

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

export function ControllerWrite({ body, label, disabled }: { body: WriteBody; label: string; disabled: boolean }) {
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
  React.useEffect(() => {
    if (status?.state === "verified") void qc.invalidateQueries({ queryKey: ["unifi"], predicate: (q) => q.queryKey[1] !== "writes" });
  }, [qc, status?.state, pending]);
  return (
    <div className="space-y-2">
      <Button disabled={disabled || pending || write.isPending} onClick={() => write.mutate()}>{label}</Button>
      {(write.error || result.error) && <p role="alert">{errorMessage(write.error ?? result.error)}</p>}
      {status && <p role="status">{WRITE_STATES[status.state]} <SafeText>{status.error?.detail ?? status.error?.code}</SafeText>
        {status.activation.map((e) => <span className="block" key={e.edge}><SafeText>{e.edge}</SafeText> · {e.active ? "Active on the edge" : "Awaiting edge activation"}</span>)}
      </p>}
    </div>
  );
}

export function MembershipEditor({ device: d }: { device: (ClientView | DeviceView) & { edge: string; mac: string } }) {
  const clientDevice = !("tags" in d);
  const memberships = clientDevice ? d.groups ?? [] : d.tags;
  const groups = useGroups(d.edge);
  const status = useControllerStatus();
  const writable = status.data?.writes_enabled && !status.error;
  const [alias, setAlias] = React.useState(d.name ?? "");
  const [edits, setEdits] = React.useState<Record<string, boolean>>({});
  const kind = clientDevice ? "client_group" : "device_tag";
  const mapped = groups.data?.flatMap((g) => {
    const binding = g.bindings.find((b) => b.edge === d.edge && b.state === "active");
    return g.site === d.site && g.kind === kind && binding ? [{ ...g, profile: binding.profile }] : [];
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
          <ControllerWrite disabled={!writable || alias.trim() === (d.name ?? "")} label="Rename in UniFi" body={{ site: d.site, op: { rename_client: { mac: d.mac, name: alias.trim() } } }} />
        </>
      )}
      <QueryView query={groups} what="Memberships">
        {() => (
          <fieldset className="space-y-2" disabled={!writable || groups.isError}>
            <legend className="font-medium">{clientDevice ? "Mapped client groups" : "Mapped device tags"}</legend>
            {mapped.length === 0 && <p className="text-small">Associate a profile under Networks first.</p>}
            {mapped.map((g) => (
              <label key={g.id} className="flex items-center gap-2">
                <input type="checkbox" checked={edits[g.id] ?? member(g.id)} onChange={(e) => setEdits({ ...edits, [g.id]: e.target.checked })} />
                <SafeText>{g.name}</SafeText> → <SafeText>{g.profile}</SafeText>
              </label>
            ))}
            <p className="text-small text-muted-foreground">Unrelated memberships stay unchanged.</p>
            <ControllerWrite disabled={!changes.add.length && !changes.remove.length} label="Update membership in UniFi"
              body={{ site: d.site, op: clientDevice ? { set_client_groups: changes } : { set_device_tags: changes } }} />
          </fieldset>
        )}
      </QueryView>
    </div>
  );
}
