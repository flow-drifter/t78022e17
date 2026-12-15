import { useState } from "react";
import { client, unwrap } from "@/api/http";
import { errorMessage, StaleEntity } from "@/api/errors";
import { saveEdgeComposed, useEdgeUnifi, useEdgeMutation, useEdgeStatus } from "@/api/queries";
import type { EdgeDef, GatewayDestination, GatewayMode, GatewayStatus, Protected } from "@/api/schema";
import type { ResolvedView } from "@/api/types";
import { Confirm } from "@/components/patterns/confirm";
import { Field } from "@/components/patterns/field";
import { IdSelect } from "@/components/patterns/select";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useEdgeResolved } from "@/features/edges/settings";
import { usableIntent } from "@/features/profiles/data";
import { deepEqual } from "@/lib/merge";
import { formatTime } from "@/lib/format";

const modes = { off: "Off", monitor: "Monitor", enforce: "Enforce" };
const choices = ["off", "monitor", "enforce"] as const;

function Preflight({ report }: { report?: GatewayStatus | null }) {
  if (!report) return <output>No current gateway preflight. Check the edge connection and helper.</output>;
  const watch = report.watchdog;
  return <div className="space-y-2 text-small">
    <p>Gateway preflight · <SafeText>{report.state?.replaceAll("_", " ") ?? "Unknown"}</SafeText></p>
    {report.state === "rolled_back" && <p role="alert">The watchdog removed Picket’s gateway rules. Restore management access, then run Monitor to verify the UniFi block before enabling Enforce again.</p>}
    {!!report.uplinks?.length && <p>Uplinks · <SafeText>{report.uplinks.join(", ")}</SafeText></p>}
    {report.families?.map((f) => <div key={f.family} className="border-l-2 pl-3">
      <p>{f.family === "ipv4" ? "IPv4" : "IPv6"} · <SafeText>{f.state?.replaceAll("_", " ")}</SafeText> · {f.misses ?? 0} misses</p>
      <SafeText>{[f.chain, f.block, f.reason].filter(Boolean).join(" · ")}</SafeText>
    </div>)}
    {Array.from(new Set(report.reasons)).map((r) => <p key={r}><SafeText>{r}</SafeText></p>)}
    {watch && !!watch.endpoints?.length && <>
      <p>Management checks · <SafeText>{watch.endpoints.join(", ")}</SafeText></p>
      <p>Last success · {formatTime(watch.last_ok_ms)} · Consecutive failures · {watch.failures ?? 0}</p>
      {watch.rolled_back_ms != null && <p>Rollback triggered · {formatTime(watch.rolled_back_ms)}</p>}
    </>}
  </div>;
}

export function GatewayPolicy({ edge }: { edge: string }) {
  const settings = useEdgeResolved(edge);
  const integrated = useEdgeUnifi(edge);
  const unsupported = integrated?.gateway_unavailable;
  const status = useEdgeStatus(edge, 10_000);
  const view = settings.data;
  const effective = view?.effective as EdgeDef | undefined;
  if (settings.error) return <p role="alert">{errorMessage(settings.error)}</p>;
  if (!view || !effective) return <p>Reading gateway settings…</p>;
  if (effective.platform !== "unifi" || !integrated) return <p>Gateway destination access requires a UniFi edge connected to this gateway’s controller.</p>;
  const report = !status.isError && status.data?.online ? status.data.gateway : null;
  return <section className="space-y-3 border-t pt-4">
    <h3 className="font-medium">Gateway destination access</h3>
    <p className="text-small">This affects the gateway’s own connections on edge <SafeText>{edge}</SafeText>. Set client access in Networks.</p>
    {unsupported && <output className="text-small"><SafeText>{unsupported}</SafeText></output>}
    {(!unsupported || report?.state === "unavailable" || report?.state === "off") && <Preflight report={report} />}
    <GatewayEditor key={JSON.stringify([edge, view.revision, view.stored])} edge={edge} view={view}
      unsupported={!!unsupported} ready={report?.state === "monitoring" || report?.state === "enforcing"} />
  </section>;
}

function GatewayEditor({ edge, view, ready, unsupported }: { edge: string; view: ResolvedView; ready: boolean; unsupported: boolean }) {
  const saved = (view.effective as EdgeDef).unifi?.gateway;
  const [mode, setMode] = useState<GatewayMode>(saved?.mode ?? "off");
  const [management, setManagement] = useState(saved?.management?.join("\n") ?? "");
  const [rows, setRows] = useState(() => (saved?.protect ?? []).map((value, key) => ({ key, value })));
  const protect = rows.map((row) => row.value);
  const update = (index: number, patch: Partial<Protected>) =>
    setRows(rows.map((row) => row.key === index ? { ...row, value: { ...row.value, ...patch } } : row));
  const endpoints = management.split("\n").map((s) => s.trim()).filter(Boolean);
  const changed = mode !== (saved?.mode ?? "off") || !deepEqual(saved?.management ?? [], endpoints) || !deepEqual(saved?.protect ?? [], protect);
  const invalid = protect.some((p) => !p.net?.trim() || (p.port != null && (!Number.isInteger(p.port) || p.port < 1 || p.port > 65535)));
  const save = useEdgeMutation((gateway: GatewayDestination) => saveEdgeComposed(edge, async () => {
    const now = usableIntent(await unwrap(client.GET("/api/ui/v1/edges/{id}/resolved", { params: { path: { id: edge } } })));
    if (!deepEqual(now.stored, view.stored) || now.revision !== view.revision) throw new StaleEntity(now.effective);
    const intent = now.stored as EdgeDef;
    return { body: { ...intent, unifi: { ...intent.unifi, gateway } }, revision: now.revision };
  }));
  const disabled = (v: GatewayMode) => (unsupported && v !== "off") || (v === "enforce" && !ready);
  const endpointLimit = mode === "off" ? 16 : 15;
  const blocked = save.isPending || invalid || endpoints.length > endpointLimit || disabled(mode);
  return <div className="space-y-3">
    <Field label="Gateway mode" help={unsupported ? "Leave this set to Off." : "Monitor counts misses. Enforce requires a verified gateway block on each uplink and a reachable management endpoint."}>
      {(c) => <IdSelect {...c} value={mode} options={choices.map((v) => ({ value: v, label: modes[v], disabled: disabled(v) }))}
        onChange={(v) => { if (v === "off" || v === "monitor" || v === "enforce") setMode(v); }} />}
    </Field>
    {!unsupported && !ready && <p className="text-small">Run Monitor and check both families before enabling Enforce.</p>}
    <Field label="Additional management endpoints" help="The watchdog also checks Core. Enter one TCP address and port per line, such as [2001:db8::1]:443."
      error={endpoints.length > endpointLimit ? `Enter at most ${endpointLimit} additional endpoints.` : undefined}>
      {(c) => <Textarea {...c} value={management} rows={2} onChange={(e) => setManagement(e.target.value)} />}
    </Field>
    {!unsupported && <p className="text-small">Protect any additional destinations needed for updates and remote management before switching to Enforce.</p>}
    {rows.map(({ value: p, key }, i) => <fieldset key={key} className="space-y-2 rounded-md border p-3">
      <legend>Protected destination {i + 1}</legend>
      <Field label="IP address or prefix">{(c) => <Input {...c} value={p.net ?? ""} onChange={(e) => update(key, { net: e.target.value.trim() })} />}</Field>
      <div className="grid grid-cols-2 gap-2">
        <Field label="Protocol">{(c) => <IdSelect {...c} nullable noneLabel="Any" value={p.proto}
          options={[{ value: "tcp", label: "TCP" }, { value: "udp", label: "UDP" }]}
          onChange={(v) => update(key, { proto: v ?? undefined })} />}</Field>
        <Field label="Port">{(c) => <Input {...c} type="number" placeholder="Any" min={1} max={65535} value={p.port ?? ""}
          onChange={(e) => update(key, { port: e.target.value === "" ? undefined : Number(e.target.value) })} />}</Field>
      </div>
      <Field label="Purpose">{(c) => <Input {...c} value={p.why ?? ""} maxLength={64} onChange={(e) => update(key, { why: e.target.value })} />}</Field>
      <Button variant="outline" onClick={() => setRows(rows.filter((row) => row.key !== key))}>Remove destination</Button>
    </fieldset>)}
    <Button variant="outline" disabled={protect.length >= 256} onClick={() => setRows([...rows, { key: (rows.at(-1)?.key ?? -1) + 1, value: { net: "" } }])}>Add protected destination</Button>
    {invalid && <p role="alert">Enter an address and use a port from 1 to 65535 or leave the port empty.</p>}
    {changed && <div>{blocked ? <Button disabled>Review gateway changes</Button> : <Confirm
      title="Change gateway destination access?" confirmLabel="Apply gateway changes"
      description={<div className="space-y-2">
        <p><SafeText>{edge}</SafeText> · {modes[mode]} · {protect.length} protected destinations · {endpoints.length} extra management endpoints</p>
        <p>UniFi blocks stay in place. Keep local management access available. If management checks fail, removing Picket’s rules may leave the gateway unreachable.</p>
      </div>}
      onConfirm={() => save.mutate({ mode, management: endpoints, protect })}>
      <Button>Review gateway changes</Button>
    </Confirm>}</div>}
    {save.error && <p role="alert">{errorMessage(save.error)}</p>}
  </div>;
}
