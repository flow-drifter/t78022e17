import * as React from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { secretNameOf, secretReference } from "@/lib/secret-refs";
import type { ControllerBody, ControllerView } from "@/api/schema";
import { errorMessage } from "@/api/errors";
import { useControllerStatus, useEdges } from "@/api/queries";
import { Confirm } from "@/components/patterns/confirm";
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
import { RecentWrites } from "./memberships";

function connectionLabel(configured: boolean, complete?: boolean) {
  if (!configured) return "Not configured";
  if (complete === undefined) return "Waiting for the first read";
  return complete ? "Connected" : "Incomplete read";
}

function capability(value: boolean) {
  return value ? "Available" : "Unavailable";
}

export function ControllerPage() {
  const status = useControllerStatus();
  const controller = status.data?.controller;
  return (
    <div className="space-y-4">
      <PageHeader title="UniFi connection" crumbs={[{ label: "Networks", to: "/networks" }, { label: "UniFi connection" }]}
        description="Picket reads networks, devices and groups from UniFi Network. If it runs on the same gateway as Picket Edge, select that edge and use the gateway’s console URL." />
      <QueryView query={status} what="Controller status">
        {(data) => (
          <Panel title="Connection" description={connectionLabel(!!controller, data.last_read?.complete)}>
            {data.last_read?.error && <p role="alert"><SafeText>{data.last_read.error.detail ?? data.last_read.error.code}</SafeText></p>}
            {controller && <p className="text-small">Last successful read {data.last_complete_read?.observed_at ? <TimeAgo value={data.last_complete_read.observed_at} /> : "never"}</p>}
            {data.last_read && <ul className="my-3 grid gap-2 text-small sm:grid-cols-2 lg:grid-cols-3">
              {Object.entries(data.last_read.capabilities).map(([key, value]) => (
                <li key={key} className="rounded-md bg-muted px-3 py-2"><SafeText className="font-medium capitalize">{key.replaceAll("_", " ")}</SafeText> · {typeof value === "boolean" ? capability(value) : <SafeText>{value}</SafeText>}</li>
              ))}
            </ul>}
            {data.sites.map((site) => <p key={site.id}><SafeText>{site.desc ?? site.name}</SafeText> · <SafeText mono>{site.id}</SafeText> · Inventory {site.freshness}</p>)}
          </Panel>
        )}
      </QueryView>
      {controller && <RecentWrites />}
      <QueryView query={status} what="Controller configuration">
        {(config) => <ControllerForm key={controllerRevision(config.controller)} initial={config.controller} />}
      </QueryView>
    </div>
  );
}

const newController: ControllerBody = {
  edge: "", url: "", api_key_secret: "", writes: false, refresh_s: 300, max_age_s: 86400,
};

function controllerRevision(controller?: ControllerView | null) {
  return controller ? controller.generation + "@" + controller.updated_at : "new";
}

function ControllerForm({ initial }: { initial?: ControllerView | null }) {
  const edges = useEdges();
  const qc = useQueryClient();
  const [draft, setDraft] = React.useState<ControllerBody>(() => initial ? ({
    edge: initial.edge, url: initial.url, api_key_secret: initial.api_key_secret,
    trust_store: initial.trust_store, pin_sha256: initial.pin_sha256,
    writes: initial.writes, refresh_s: initial.refresh_s, max_age_s: initial.max_age_s,
  }) : newController);
  const [pinned, setPinned] = React.useState(!!initial?.pin_sha256);
  const save = useMutation({
    mutationFn: () => unwrap(client.PUT("/api/ui/v1/unifi/controller", { body: draft, params: { query: { revision: controllerRevision(initial) } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["unifi"] }),
  });
  const disconnect = useMutation({
    mutationFn: () => unwrap(client.DELETE("/api/ui/v1/unifi/controller")),
    onSuccess: async () => {
      save.reset();
      await qc.invalidateQueries({ queryKey: ["unifi"] });
      setDraft(newController);
      setPinned(false);
    },
  });
  const replaces = initial && (draft.edge !== initial.edge || draft.url !== initial.url ||
    draft.api_key_secret !== initial.api_key_secret || (draft.trust_store ?? null) !== (initial.trust_store ?? null) ||
    (draft.pin_sha256 ?? null) !== (initial.pin_sha256 ?? null));
  const update = (fields: Partial<ControllerBody>) => { disconnect.reset(); save.reset(); setDraft({ ...draft, ...fields }); };
  return (
    <Panel title="Access to UniFi Network">
      <form className="space-y-4" onSubmit={(event) => { event.preventDefault(); save.mutate(); }}>
        <fieldset disabled={save.isPending || disconnect.isPending} className="space-y-4">
          <FieldGrid>
            <Field label="Designated edge" help="One edge reads UniFi for all sites and sends any changes you allow." required>
              {(c) => <IdSelect {...c} value={draft.edge || null} onChange={(edge) => update({ edge: edge ?? "" })}
                options={(edges.data ?? []).map((e) => ({ value: e.id ?? "", label: e.name || e.id }))} />}
            </Field>
            <Field label="Console URL" required>
              {(c) => <Input {...c} type="url" required pattern="https://.+" title="An HTTPS console URL" placeholder="https://console.example" value={draft.url} onChange={(e) => update({ url: e.target.value })} />}
            </Field>
            <Field label="API key" required>
              {(c) => <SecretField control={c} label="API key" value={draft.api_key_secret ? secretReference(draft.api_key_secret) : ""} onChange={(value) => update({ api_key_secret: secretNameOf(value) ?? "" })} />}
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
              {(c) => <TrustStorePicker {...c} purpose="Verify the console certificate on the designated edge." value={draft.trust_store ?? null} onChange={(trust_store) => update({ trust_store })} />}
            </Field>
          )}
          <FieldGrid>
            <Field label="Refresh interval (seconds)">{(c) => <Input {...c} required type="number" min={60} max={3600} value={draft.refresh_s ?? ""} onChange={(e) => update({ refresh_s: e.target.valueAsNumber || null })} />}</Field>
            <Field label="Maximum assignment age (seconds)" help="Expired assignments refuse DNS until a complete refresh succeeds.">
              {(c) => <Input {...c} required type="number" min={Math.max(900, 2 * (draft.refresh_s ?? 300))} max={604800} value={draft.max_age_s ?? ""} onChange={(e) => update({ max_age_s: e.target.valueAsNumber || null })} />}
            </Field>
          </FieldGrid>
          <Field label="Allow controller writes" help="Requires a writable API key. Changes affect the controller and other applications using those objects.">
            {(c) => <Switch {...c} checked={draft.writes} onCheckedChange={(writes) => update({ writes })} />}
          </Field>
          {initial?.writes && (!draft.writes || replaces) && (
            <p className="text-small text-attention-foreground">Check Networks before changing write access. Managed redirects can keep sending DNS to an old listener until UniFi removes them.</p>
          )}
          {replaces && (
            <label className="flex items-start gap-2 rounded-md border p-3">
              <input type="checkbox" required className="mt-1" />
              <span>Replace the controller connection and suspend existing assignments. Integrated edges will refuse DNS until a complete read succeeds and I confirm each assignment in Networks.</span>
            </label>
          )}
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={!draft.edge || !draft.api_key_secret}>Save controller</Button>
            {initial && <Confirm title="Disconnect UniFi?" destructive confirmLabel="Disconnect"
              description="Core will stop issuing assignments. Integrated edges will refuse DNS when they receive the change or their leases expire. Check managed redirects before disconnecting."
              onConfirm={() => disconnect.mutate()}>
              <Button variant="outline" type="button">Disconnect controller</Button>
            </Confirm>}
          </div>
        </fieldset>
        {(disconnect.error || save.error || edges.error) && <p role="alert">{errorMessage(disconnect.error ?? save.error ?? edges.error)}</p>}
        {save.isSuccess && <output>Configuration saved. Set the UniFi site ID in each edge’s settings, then check the connection and site list here.</output>}
      </form>
    </Panel>
  );
}
