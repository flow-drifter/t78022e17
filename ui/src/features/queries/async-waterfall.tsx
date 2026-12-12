import { useId, useState } from "react";
import { ChevronDownIcon } from "lucide-react";
import { escapeControl } from "@/lib/text";
import { SafeText } from "@/components/patterns/text";
import type { LogDetail } from "./evidence";
import { Axis, axisLimit, markerPosition, segment, time, TimingJson } from "./timing-axis";

type Trace = NonNullable<LogDetail["async_waterfall"]>;
type Lookup = Trace["spans"][number];

function phases(s: Lookup) {
  const q = s.queued_us;
  const start = s.start_us;
  const end = s.end_us;
  if (s.outcome === "pending") return "Awaiting completion";
  if (s.outcome === "queue_full") return "Queue full at admission";
  if (s.outcome === "superseded" && end == null) return "Superseded before completion";
  if (q == null || end == null) return "Timing unavailable";
  if (start == null && q === end) return "Settled at admission";
  if (start == null) return `Waited ${time(end-q)}`;
  const waited = Math.max(0, start - q);
  const ran = Math.max(0, end - Math.max(q, start));
  const label = start < q ? "joined in flight" : "provider lookup";
  return `${time(waited)} before lookup · ${time(ran)} ${label}`;
}

export function AsyncWaterfall({ trace }: { readonly trace: Trace }) {
  const [selectedProvider, setSelectedProvider] = useState<string>();
  const [expanded, setExpanded] = useState(true);
  const rows = trace.spans;
  const selected = rows.find(s => s.provider === selectedProvider);
  const titleId = useId();
  const latest = Math.max(0, ...rows.map(s => s.end_us ?? s.queued_us ?? 0));
  const scale = latest > 0 ? axisLimit(latest) : 0;
  return <section aria-labelledby={titleId} className="min-w-0 rounded-lg border bg-card">
    <div className="flex flex-wrap items-center justify-between gap-x-2 px-4 py-2">
      <h2 id={titleId} className="text-section font-semibold">
        <button type="button" aria-expanded={expanded} aria-controls={`${titleId}-chart`} aria-describedby={`${titleId}-count`}
          onClick={() => setExpanded(!expanded)} className="flex cursor-pointer items-center gap-2 rounded py-1">
          <ChevronDownIcon aria-hidden="true" size={16} className={expanded ? "" : "-rotate-90"} />
          Async lookup waterfall
        </button>
      </h2>
      <span id={`${titleId}-count`} className="text-caption text-muted-foreground">Picket core · {rows.length} {rows.length === 1 ? "provider" : "providers"}</span>
    </div>
    <div hidden={!expanded} id={`${titleId}-chart`} className="waterfall mx-4 mb-3">
      <p className="border-t px-2 pt-2 text-small text-muted-foreground">Core runs these background checks independently of the DNS reply.</p>
      <div className="flex flex-wrap gap-x-4 gap-y-1 px-2 py-2 text-caption text-muted-foreground">
        <span><i aria-hidden className="waterfall-hatch mr-1.5 inline-block h-2 w-4 text-info" />Wait before lookup</span>
        <span><i aria-hidden className="mr-1.5 inline-block h-2 w-4 rounded-sm bg-info" />Provider call</span>
        <span><i aria-hidden className="mr-1.5 inline-block size-1.5 rotate-45 bg-info" />Completion</span>
      </div>
      <Axis scale={scale} origin="Since core first queued it" column="Finished" />
      {rows.map(s => {
        const end = s.end_us, start = s.start_us, q = s.queued_us;
        const waitEnd = start ?? end;
        return <button key={s.provider} type="button" aria-pressed={s === selected} onClick={() => setSelectedProvider(selected === s ? undefined : s.provider)}
          className="waterfall-row waterfall-grid border-t">
          <span className="waterfall-label">
            <strong className="block"><SafeText>{s.provider}</SafeText></strong>
            <span className="block text-caption">{escapeControl(s.outcome.replaceAll("_", " "))}{s.shared && " · shared lookup"}</span>
            <span className="block text-caption text-muted-foreground">{phases(s)}{s.prior_failures > 0 && ` · Previous failures: ${s.prior_failures}`}</span>
          </span>
          <span aria-hidden="true" className="waterfall-lane text-info" data-untimed={!scale || undefined}>
            {waitEnd != null && q != null && waitEnd > q && <i className="waterfall-bar waterfall-hatch" style={segment(q, waitEnd, scale)} />}
            {start != null && end != null && q != null && <i className="waterfall-bar" style={segment(Math.max(start, q), end, scale)} />}
            {end != null && <i className="waterfall-diamond" style={markerPosition(end, scale)} />}
          </span>
          <span className="waterfall-value">{end == null ? "—" : `+${time(end)}`}</span>
        </button>;
      })}
      {trace.truncated && <p className="text-small text-attention-foreground">Partial trace. Additional providers were omitted.</p>}
      {!selected && rows.length > 0 && <p className="waterfall-hint">Select a provider to inspect its recorded JSON.</p>}
      {selected && <div className="waterfall-detail">
        <div><strong><SafeText>{selected.provider}</SafeText></strong><p>{phases(selected)}</p></div>
        <TimingJson title={escapeControl(selected.provider)} value={selected} />
      </div>}
    </div>
  </section>;
}
