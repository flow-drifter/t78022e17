import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { UnifiController } from "@/api/schema";
import { errorMessage } from "@/api/errors";
import { useEdges } from "@/api/queries";
import { Field, FieldGrid } from "@/components/patterns/field";
import { PageHeader, Panel } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { SecretField } from "@/features/secrets/secret-fields";
import { TrustStorePicker } from "@/features/trust-stores/trust-store-picker";
import { TimeAgo } from "@/components/patterns/time";
import { useControllerStatus } from "./shared";

export function ControllerPage() {
  const settings = useQuery({
    queryKey: ["unifi", "controller"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/controller", { signal })),
  });
  const status = useControllerStatus();
  const controller = status.data?.controller;
  return (
    <div className="space-y-4">
      <PageHeader title="UniFi controller" crumbs={[{ label: "Networks", to: "/networks" }, { label: "Controller" }]}
        description="One edge connects to UniFi for every site. Start with read-only access and verify the controller before allowing changes." />
      <QueryView query={settings} what="Controller configuration">
        {(config) => <ControllerForm initial={config} />}
      </QueryView>
      <QueryView query={status} what="Controller status">
        {(data) => (
          <Panel title="Connection" description={controller?.state ?? "Not configured"}>
            {controller?.error && <p role="alert"><SafeText>{controller.error.detail}</SafeText></p>}
            {controller && <p className="text-small">Last successful read {controller.last_success ? <TimeAgo value={controller.last_success} /> : "never"}</p>}
            {controller && <ul className="space-y-1">
              {Object.entries(controller.capabilities).map(([key, value]) => (
                <li key={key}><SafeText>{key.replaceAll("_", " ")}</SafeText> · {typeof value === "boolean" ? value ? "Available" : "Unavailable" : <SafeText>{value}</SafeText>}</li>
              ))}
            </ul>}
            {data.sites.map((site) => <p key={site.site}><SafeText>{site.name}</SafeText> · <SafeText mono>{site.site}</SafeText></p>)}
          </Panel>
        )}
      </QueryView>
    </div>
  );
}

function ControllerForm({ initial }: { initial: UnifiController | null }) {
  const edges = useEdges();
  const qc = useQueryClient();
  const [draft, setDraft] = React.useState<UnifiController>(initial ?? {
    edge: "", url: "", api_key: "", trust_store: null, pin_sha256: null, writes: false, refresh: "5m", max_age: "24h",
  });
  const [pinned, setPinned] = React.useState(!!initial?.pin_sha256);
  const save = useMutation({
    mutationFn: () => unwrap(client.PUT("/api/ui/v1/unifi/controller", { body: draft })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["unifi"] }),
  });
  const update = (fields: Partial<UnifiController>) => { save.reset(); setDraft({ ...draft, ...fields }); };
  return (
    <Panel title="Controller access">
      <form className="space-y-4" onSubmit={(event) => { event.preventDefault(); save.mutate(); }}>
        <fieldset disabled={save.isPending} className="space-y-4">
          <FieldGrid>
            <Field label="Designated edge" required>
              {(c) => <IdSelect {...c} value={draft.edge || null} onChange={(edge) => update({ edge: edge ?? "" })}
                options={(edges.data ?? []).map((e) => ({ value: e.id!, label: e.name || e.id }))} />}
            </Field>
            <Field label="Console URL" required>
              {(c) => <Input {...c} type="url" required pattern="https://.+" title="An HTTPS console URL" placeholder="https://console.example" value={draft.url} onChange={(e) => update({ url: e.target.value })} />}
            </Field>
            <Field label="API key" required>
              {(c) => <SecretField control={c} label="API key" value={draft.api_key} onChange={(api_key) => update({ api_key: api_key ?? "" })} />}
            </Field>
            <Field label="Verify the console certificate with">
              {(c) => <IdSelect {...c} value={pinned ? "pin" : "store"}
                options={[{ value: "store", label: "Certificate authorities" }, { value: "pin", label: "SHA-256 fingerprint" }]}
                onChange={(mode) => {
                  setPinned(mode === "pin");
                  update({ trust_store: null, pin_sha256: null });
                }} />}
            </Field>
          </FieldGrid>
          {pinned ? (
            <Field label="Certificate SHA-256" required help="Verify this fingerprint independently. Renewing the certificate requires a new fingerprint.">
              {(c) => <Input {...c} required pattern="[a-f0-9]{64}" spellCheck={false} autoComplete="off" title="64 hexadecimal digits"
                value={draft.pin_sha256 ?? ""} onChange={(e) => update({ pin_sha256: e.target.value.replaceAll(":", "").trim().toLowerCase() || null })} />}
            </Field>
          ) : (
            <Field label="TLS trust store">
              {(c) => <TrustStorePicker {...c} purpose="Verify the console certificate on the designated edge." value={draft.trust_store} onChange={(trust_store) => update({ trust_store })} />}
            </Field>
          )}
          <FieldGrid>
            <Field label="Refresh interval">{(c) => <Input {...c} value={draft.refresh} onChange={(e) => update({ refresh: e.target.value })} />}</Field>
            <Field label="Maximum assignment age" help="Expired assignments refuse DNS until a complete refresh succeeds.">
              {(c) => <Input {...c} value={draft.max_age} onChange={(e) => update({ max_age: e.target.value })} />}
            </Field>
          </FieldGrid>
          <Field label="Allow controller writes" help="Requires a writable API key. Changes affect the controller and other applications using those objects.">
            {(c) => <Switch {...c} checked={draft.writes} onCheckedChange={(writes) => update({ writes })} />}
          </Field>
          <Button type="submit" disabled={!draft.edge || !draft.api_key}>Save controller</Button>
        </fieldset>
        {(save.error || edges.error) && <p role="alert">{errorMessage(save.error ?? edges.error)}</p>}
        {save.isSuccess && <p role="status">Configuration saved. Set the UniFi site ID in each edge’s settings, then check the connection and site list here.</p>}
      </form>
    </Panel>
  );
}
