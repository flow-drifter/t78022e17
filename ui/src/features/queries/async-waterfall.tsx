import { useState } from "react";
import { escapeControl } from "@/lib/text";
import { SafeText } from "@/components/patterns/text";
import { Panel } from "@/components/patterns/page";
import type { LogDetail } from "./evidence";
import { Axis, axisLimit, segment, time, TimingJson } from "./timing-axis";

type Trace = NonNullable<LogDetail["async_waterfall"]>;
type Lookup = Trace["spans"][number];
const hatch = { backgroundImage: "repeating-linear-gradient(120deg,currentColor 0 1px,transparent 1px 4px)" };

function phases(s: Lookup) {
  const q = s.queued_us;
  const start = s.start_us;
  const end = s.end_us;
  if (s.outcome === "pending") return "Awaiting completion";
  if (s.outcome === "queue_full") return "Queue full at admission";
  if (s.outcome === "superseded" && end == null) return "Superseded before completion";
  if (q == null || end == null) return "Timing unavailable";
  if (start == null && q === end) return "Settled at admission";
  if (start == null) return `Waited ${time(end-q)} · finished +${time(end)}`;
  const waited = Math.max(0, start - q);
  const ran = Math.max(0, end - Math.max(q, start));
  const label = start < q ? "joined in flight" : "provider lookup";
  return `${time(waited)} before lookup · ${time(ran)} ${label} · finished +${time(end)}`;
}

export function AsyncWaterfall({ trace }: { readonly trace: Trace }) {
  const [selectedProvider, setSelectedProvider] = useState<string>();
  const rows = trace.spans;
  const selected = rows.find(s => s.provider === selectedProvider) ?? rows[0];
  const scale = axisLimit(Math.max(1, ...rows.map(s => s.end_us ?? s.queued_us ?? 0)));
  return <Panel title="Async lookup waterfall" description="Background providers on Picket Core. Times start when Core first queued work for this query.">
    <details open><summary className="cursor-pointer text-small font-semibold">Background providers ({rows.length})</summary>
      <div className="mt-3 space-y-2">
        <div className="flex flex-wrap gap-4 text-caption text-muted-foreground">
          <span><i aria-hidden="true" className="mr-1 inline-block h-2 w-4" style={hatch} />Wait before lookup</span>
          <span><i aria-hidden="true" className="mr-1 inline-block h-2 w-4 bg-info" />Provider lookup</span>
          <span>◆ Completion</span>
        </div>
        <Axis scale={scale} origin="Since first Core enqueue" />
        {rows.map(s => {
          const end = s.end_us, start = s.start_us, q = s.queued_us;
          const waitEnd = start ?? end;
          return <button key={s.provider} type="button" aria-pressed={s === selected} onClick={() => setSelectedProvider(s.provider)}
            className="grid w-full grid-cols-[44%_1fr] items-center rounded border border-transparent px-1 py-2 text-left text-small hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring aria-pressed:border-border aria-pressed:bg-muted">
            <span className="pr-2"><strong className="block break-words"><SafeText>{s.provider}</SafeText></strong>
              <span className="block text-caption">{escapeControl(s.outcome.replaceAll("_", " "))}{s.shared && " · shared lookup"}</span>
              <span className="block text-caption text-muted-foreground">{phases(s)}{s.prior_failures > 0 && ` · Previous failures: ${s.prior_failures}`}</span></span>
            <span aria-hidden="true" className="relative h-4 rounded-sm bg-muted">
              {waitEnd != null && q != null && waitEnd > q && <i className="absolute top-1 h-2 text-muted-foreground" style={{...hatch,...segment(q,waitEnd,scale)}} />}
              {start != null && end != null && q != null && <i className="absolute top-1 h-2 min-w-px bg-info" style={segment(Math.max(start,q),end,scale)} />}
              {end != null && <i className="absolute top-1 h-2 w-2 -translate-x-1/2 rotate-45 bg-info" style={{ left: `clamp(4px, ${100 * end / scale}%, calc(100% - 4px))` }} />}
            </span>
          </button>;
        })}
        {trace.truncated && <p className="text-small">Partial trace. Additional providers were omitted.</p>}
        {selected && <div className="space-y-1 border-t pt-2 text-small">
          <strong><SafeText>{selected.provider}</SafeText></strong>
          <p>{phases(selected)}</p>
          <TimingJson title={escapeControl(selected.provider)} value={selected} />
        </div>}
      </div>
    </details>
  </Panel>;
}
