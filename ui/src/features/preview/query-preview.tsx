import * as React from "react";
import type { MethodResponse } from "openapi-fetch";
import { client, unwrap } from "@/api/http";
import { useEdges } from "@/api/queries";
import type { components } from "@/api/schema";
import { DetailSheet } from "@/components/patterns/detail-sheet";
import { Field } from "@/components/patterns/field";
import { FormShell, useFormState } from "@/components/patterns/form-shell";
import { Explain, Panel } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { MATCH_ROLE, PROFILE_REASON, QUERY_PREVIEW_ADDRESS_FROM, QUERY_PREVIEW_MAC_FROM, QUERY_PREVIEW_CONFIRMATION, QUERY_PREVIEW_MATCH, QUERY_PREVIEW_OUTCOME, QUERY_PREVIEW_POLICY, QUERY_PREVIEW_STAGE, label } from "@/lib/terms";

type Preview = MethodResponse<typeof client, "post", "/api/ui/v1/preview">;
type Result = Preview["before"];
type Change = components["schemas"]["ImpactBody"];

export function sampleRecords(text: string): components["schemas"]["SampleRecord"][] | undefined {
  if (!text.trim()) return undefined;
  return text.trim().split(/\n/).filter((line) => line.trim()).map((line) => {
    const [name, type, data, ttl, extra] = line.trim().split(/\s+/);
    if (!name || !type || !data || !ttl || extra || !/^\d+$/.test(ttl)) throw new Error("Use one record per line: name, type, value, TTL in seconds.");
    return { name, type: type.toUpperCase(), data, ttl: Number(ttl) };
  });
}

function RuleMatch({ value: m }: { value: components["schemas"]["PreviewMatch"] }) {
  const role = typeof m.role === "string" ? m.role : "overridden";
  const cancelled = typeof m.role === "object" && m.role.overridden;
  return <li><SafeText mono>{m.rule}</SafeText> · <SafeText>{m.feed}</SafeText> · {label(MATCH_ROLE, role)}{cancelled === "badfilter" && " by $badfilter"}</li>;
}
function Stage({ value: s }: { value: Result["stages"][number] }) {
  const outcome = typeof s.outcome === "string" ? s.outcome : "rewrite" in s.outcome ? "rewrite" : "host_mapping";
  return <div className="mt-2"><p>{label(QUERY_PREVIEW_STAGE, s.stage)}: <SafeText mono>{s.value}</SafeText> ({s.qtype}) · <SafeText>{s.bundle}</SafeText> · {label(QUERY_PREVIEW_MATCH, outcome)}</p><ul>{s.matches.map((m, i) => <RuleMatch key={i} value={m} />)}</ul></div>;
}

function ResultView({ result, title }: { result: Result; title: string }) {
  const p = result.policy;
  return <section aria-label={title} className="space-y-2 border-t pt-3 text-body">
    <h3 className="font-semibold">{title}: {label(QUERY_PREVIEW_OUTCOME, result.outcome)}</h3>
    <p>{label(QUERY_PREVIEW_POLICY, p.kind)} · {label(QUERY_PREVIEW_CONFIRMATION, p.confirmation)}{!p.online && " · Edge offline"}</p>
    <p>Profile: {result.selection.reason === "unknown_address" ? label(PROFILE_REASON, result.selection.reason) : <><SafeText>{result.selection.profile ?? "No profile admits this device"}</SafeText> · {label(PROFILE_REASON, result.selection.reason)}</>}</p>
    <p className="break-all text-small">Core serves configuration <SafeText mono>{p.serving_configuration}</SafeText>. Edge last reported <SafeText mono>{p.applied_configuration ?? "none"}</SafeText>.</p>
    {result.winning_rule && <div><p className="font-medium">Deciding rule</p><Stage value={result.winning_rule} /></div>}
    <details><summary className="cursor-pointer">Policy versions and matcher trace</summary>
      <dl>{Object.entries(p.evaluated_heads).map(([bundle, head]) => <div key={bundle}><dt><SafeText>{bundle}</SafeText></dt><dd className="break-all"><SafeText mono>{head}</SafeText></dd></div>)}</dl>
      {Object.keys(p.proposed_feed_runs).length > 0 && <><p>Proposed bundle feed inputs (awaiting compilation)</p><pre className="overflow-auto text-small">{JSON.stringify(p.proposed_feed_runs, null, 2)}</pre></>}
      <p className="text-small">Edge last reported bundle versions</p><pre className="overflow-auto text-small">{JSON.stringify(p.applied_heads, null, 2)}</pre>
      {result.stages.map((s, i) => <Stage key={i} value={s} />)}
      {result.providers.length > 0 && <div><p>Providers (none called)</p><ul>{result.providers.map((p) => {
        return <li key={p.provider}><SafeText>{p.provider}</SafeText>: {p.would_consult ? "would ask before answering" : p.cached_verdict_unknown ? "cached verdict could apply; no live call for this type" : "outside this query's scope"}</li>;
      })}</ul></div>}
      <p>Response</p><pre className="overflow-auto text-small">{JSON.stringify(result.response, null, 2)}</pre>
    </details>
    {result.sample_returned != null && <p>Sample answer: {result.sample_returned ? "would be returned" : result.outcome === "servfail" || result.outcome === "refused" ? "would not be returned" : "would be replaced"}.</p>}
    {result.host_mapping_rewrites && <p>A host mapping would replace the answer.</p>}
    {result.grants.length > 0 && <div><p>Conditional firewall requests</p><ul>{result.grants.map((g) => <li key={g.address}><SafeText mono>{g.address}</SafeText>: answer TTL {g.client_ttl}s, grant timeout {g.timeout_s}s</li>)}</ul></div>}
    {result.notes.length > 0 && <ul className="text-small text-muted-foreground">{result.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
    {result.unknowns.length > 0 && <div><p className="font-medium">What could still change</p><ul className="list-disc space-y-1 pl-5">{result.unknowns.map((u) => <li key={u}>{u}</li>)}</ul></div>}
  </section>;
}

type PreviewProps = { device?: string; edge?: string; address?: string; profile?: string; proposedChange?: Change };

export function QueryPreviewTrigger(props: PreviewProps) {
  return <QueryPreview {...props} compact />;
}

export function QueryPreview({ device = "", edge = "", address = "", profile, proposedChange, compact = false }: PreviewProps & { compact?: boolean }) {
  const [open, setOpen] = React.useState(false);
  const [answer, setAnswer] = React.useState<{ input: string; value: Preview } | null>(null);
  const setResult = () => setAnswer(null);
  const edges = useEdges();
  const [baseline, setBaseline] = React.useState<{ device: string; edge: string; address: string; name: string; qtype: string; compare: string; head: string; sample: string } | null>(null);
  const compareOf = (v: { compare: string }) => v.compare === "proposed" && !proposedChange ? "none" : v.compare;
  const form = useFormState({
    purpose: "preview",
    initial: baseline ?? { device, edge, address, name: "", qtype: "A", compare: compact && proposedChange ? "proposed" : "none", head: "", sample: "" },
    validate: (v) => {
      const errors: Record<string, string> = {};
      for (const key of ["edge", "device", "name", "qtype"] as const) if (!v[key].trim()) errors[key] = "Required";
      if (compareOf(v) === "historical" && !/^[0-9a-f]{16,64}$/i.test(v.head)) errors.head = "Enter 16 to 64 hexadecimal characters from a retained bundle version.";
      try { sampleRecords(v.sample); } catch { errors.sample = "Use one record per line: name type value TTL. Supported types: A, AAAA, CNAME."; }
      return errors;
    },
    save: async (v) => {
      setResult();
      const answer = await unwrap(client.POST("/api/ui/v1/preview", { body: {
        edge: v.edge.trim(), device: v.device.trim(), address: v.address.trim() || undefined,
        profile, name: v.name.trim(), qtype: v.qtype.trim(), policy: "serving",
        after: compareOf(v) === "proposed" ? "proposed" : compareOf(v) === "historical" ? { head: v.head } : undefined,
        proposed_change: compareOf(v) === "proposed" ? proposedChange : undefined,
        sample_answer: sampleRecords(v.sample),
      } }));
      setBaseline(v);
      setAnswer({ input: JSON.stringify({ v, proposedChange, profile }), value: answer });
    },
  });
  const v = form.values;
  const result = answer?.input === JSON.stringify({ v, proposedChange, profile }) ? answer.value : null;
  const field = (key: "device" | "address" | "name" | "qtype" | "head", text: string, help?: string) => <Field {...form.field(key)} label={text} help={help}>{(control) => <Input {...control} value={v[key]} onChange={(e) => { form.set(key, e.target.value); setResult(); }} />}</Field>;
  const controls = <>
    <Button type="button" variant="outline" className={compact ? undefined : "mt-2"} onClick={() => { setResult(); setOpen(true); }}>Preview a query</Button>
    <DetailSheet open={open} onClose={() => setOpen(false)} title="Preview a query" description={profile ? `Through profile ${profile}'s listener endpoint. Source admission still applies.` : "Using the profile chosen for a plain request from the device."}>
      <FormShell form={form} purpose="preview" label="Preview a query" labels={{ edge: "Edge", device: "Device", name: "Name", qtype: "Query type", head: "Bundle version", sample: "Sample answer" }} saveLabel="Preview query" savingLabel="Evaluating…">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field {...form.field("edge")} label="Edge">
            {control => <IdSelect {...control} nullable noneLabel="Choose an edge" value={v.edge || null}
              options={(edges.data ?? []).flatMap(e => e.id ? [{ value: e.id, label: e.name || e.id }] : [])}
              onChange={edgeId => { form.set("edge", edgeId ?? ""); setResult(); }} />}
          </Field>
          {field("device", "Device", "Client name, MAC or source IP address.")}
          {field("address", "Source address", "Optional when the device is an IP address; otherwise use its address on this edge.")}
          {field("name", "Name")}{field("qtype", "Query type")}
          <Field label="Compare with">
            {control => <IdSelect {...control} value={compareOf(v)} options={[
              { value: "none", label: "Serving policy only" },
              ...(proposedChange ? [{ value: "proposed", label: "Pending change" }] : []),
              { value: "historical", label: "Retained bundle version" },
            ]} onChange={value => { form.set("compare", value ?? "none"); setResult(); }} />}
          </Field>
          {compareOf(v) === "historical" && field("head", "Bundle version", "Other bundles and profile assignments remain those of the serving configuration.")}
        </div>
        <Field {...form.field("sample")} label="Sample answer (optional)" help="One record per line: example.org A 192.0.2.1 60. Up to 64 A, AAAA or CNAME records.">{(control) => <Textarea {...control} rows={3} value={v.sample} onChange={(e) => { form.set("sample", e.target.value); setResult(); }} />}</Field>
      </FormShell>
      {result && <div aria-live="polite" className="space-y-3"><div className="text-body">
        <p>Source address: <SafeText mono>{result.source.address ?? "Unknown"}</SafeText>{result.source.address && <> · {label(QUERY_PREVIEW_ADDRESS_FROM, result.source.address_from)} {result.source.last_seen_at && <time dateTime={result.source.last_seen_at}>{result.source.last_seen_at}</time>}</>}</p>
        <p>MAC: <SafeText mono>{result.source.mac ?? "Unknown"}</SafeText>{result.source.mac && <> · {label(QUERY_PREVIEW_MAC_FROM, result.source.mac_from)}</>}</p>
      </div><ResultView result={result.before} title={result.after ? "Before" : "Result"} />{result.after && <ResultView result={result.after} title="After" />}</div>}
    </DetailSheet>
  </>;
  return compact ? controls : <Panel title="Preview a query">
    <Explain>See how this device's query would be handled before changing protection. Names stay on core; no DNS, provider calls or firewall grants are made.</Explain>
    {controls}
  </Panel>;
}
