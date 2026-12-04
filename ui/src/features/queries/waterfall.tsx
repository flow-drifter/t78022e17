import * as React from "react";
import { ChevronDownIcon, ChevronRightIcon } from "lucide-react";
import { AsyncWaterfall } from "./async-waterfall";
import { Axis, axisLimit, segment, time, TimingJson } from "./timing-axis";
import { Panel } from "@/components/patterns/page";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { escapeControl } from "@/lib/text";
import type { LogDetail } from "./evidence";

type Span = NonNullable<LogDetail["trace"]>["spans"][number];
const LABELS = new Map(Object.entries({
  admission: "Admission and profile", query_filter: "Query filter", answer_cache: "Answer cache",
  resolution: "DNS resolution", upstream_attempt: "Upstream attempt", provider: "Lookup provider",
  response_checks: "Response checks", firewall: "Firewall", reply: "Build reply",
}));
const COMPACT = new Set(["answer_cache", "resolution", "upstream_attempt", "provider", "firewall"]);
const words = (s: string) => escapeControl(s.replaceAll("_", " "));
const label = (s: Span) => LABELS.get(s.operation) ?? words(s.operation);

function group(s: Span) {
  if (s.operation === "resolution" || s.operation === "upstream_attempt") return "Upstream DNS";
  if (s.operation === "provider") return "Inline lookup providers";
  if (["firewall", "response_checks", "reply"].includes(s.operation)) return "Reply to client";
  return "Request handling";
}

function toggleLabel(s: Span, collapsed: boolean) {
  const action = collapsed ? "Expand" : "Collapse";
  const source = s.source ? ` for ${escapeControl(s.source)}` : "";
  const role = s.role ? ` (${words(s.role)})` : "";
  return `${action} ${label(s)} operations${source}${role}, span ${s.id}`;
}

function labelPadding(s: Span, hasChildren: boolean) {
  if (s.parent != null) return "pl-10";
  return hasChildren ? "pl-7" : "pl-2";
}

export function Waterfall({ record }: { readonly record: LogDetail }) {
  const [full, setFull] = React.useState(true);
  const [selectedId, select] = React.useState<number>();
  const [collapsed, collapse] = React.useState<ReadonlySet<number>>(new Set());
  const trace = record.trace;
  const total = (record.us as { total?: number } | null)?.total;
  // IDs index the array and parents precede their children. Check before traversing a retained tree.
  if (!trace || typeof total !== "number" || !Array.isArray(trace.spans) || trace.spans.length > 32 ||
      trace.spans.some((s: Span | null, i) => s === null || s.id !== i ||
        (s.parent != null && (!Number.isInteger(s.parent) || s.parent < 0 || s.parent >= i)))) {
    return <Panel title="Request waterfall"><p className="text-small text-muted-foreground">Timing trace unavailable for this query.</p></Panel>;
  }
  const children = new Map<number | null, Span[]>();
  for (const span of trace.spans) {
    const parent = span.parent ?? null;
    const siblings = children.get(parent) ?? [];
    siblings.push(span);
    children.set(parent, siblings);
  }
  const sections = new Map<string, Span[]>();
  const compact = trace.spans.some((s) => COMPACT.has(s.operation));
  function addChildren(parent: number | null, section?: string) {
    for (const s of (children.get(parent) ?? []).sort((a, b) => a.start_us - b.start_us)) {
      let heading = section;
      if (full || !compact || COMPACT.has(s.operation)) {
        heading ??= group(s);
        const bucket = sections.get(heading) ?? [];
        bucket.push(s);
        sections.set(heading, bucket);
        if (collapsed.has(s.id)) continue;
      }
      addChildren(s.id, heading);
    }
  }
  addChildren(null);
  const rows = [...sections].flatMap(([heading, spans]) =>
    spans.map((span, i) => ({ span, heading: i === 0 ? heading : undefined })));
  const selected = (rows.find(({span}) => span.id === selectedId) ?? rows[0])?.span;
  const toggle = (id: number) => collapse((old) => {
    const next = new Set(old);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    return next;
  });
  const delivery = trace.delivery;
  const scale = axisLimit(delivery?.end_us ?? total);
  const deliveryLabels = { sent: "Answer sent by Edge", failed: "Send failed", cancelled: "Delivery cancelled", http_handoff: "Response handed to HTTP" };
  const deliveryTitle = delivery ? deliveryLabels[delivery.outcome] : "Edge processing complete";
  const tones = {
    sent: "bg-ok-surface text-ok-foreground", failed: "bg-critical-surface text-critical-foreground",
    cancelled: "bg-attention-surface text-attention-foreground", http_handoff: "bg-info-surface text-info-foreground",
  };
  const deliveryTone = delivery ? tones[delivery.outcome] : "bg-muted text-foreground";
  const deliverySelected = Boolean(delivery && (selectedId === -1 || !selected));
  const marker = delivery && { left: `clamp(4px, ${100 * delivery.end_us / scale}%, calc(100% - 4px))` };
  return (
    <><Panel title="Request waterfall" description="Upstream DNS and inline provider waits share the Edge request clock.">
      <div className="space-y-3">
        <div className={`flex flex-wrap items-center justify-between gap-2 rounded-md px-3 py-2 ${deliveryTone}`}>
          <span className="flex flex-wrap items-baseline gap-2"><strong>{deliveryTitle}</strong><span className="font-mono text-body">{time(delivery?.end_us ?? total)}</span><span className="text-caption"><SafeText>{record.rcode}</SafeText> · {record.proto.toUpperCase()}</span></span>
          {compact && trace.spans.some((s) => !COMPACT.has(s.operation)) && (
            <Button variant="outline" size="sm" aria-expanded={full} onClick={() => setFull(!full)}>{full ? "Show compact timeline" : "Show full timeline"}</Button>
          )}
        </div>
        {trace.truncated && <p className="text-small text-attention-foreground">Partial trace. Some operations or source names were omitted.</p>}
        {!rows.length && <p className="text-small">No operations retained.</p>}
        {(rows.length > 0 || delivery) && (
          <div className="space-y-1">
            <Axis origin="Since Edge request start" scale={scale} />
            {rows.map(({span: s, heading}) => (
              <React.Fragment key={s.id}>
                {heading && <div className="border-y bg-muted/50 px-2 py-1 text-caption font-semibold">{heading}</div>}
                <div className="relative">
                {children.has(s.id) && (
                  <button type="button" aria-label={toggleLabel(s, collapsed.has(s.id))} aria-expanded={!collapsed.has(s.id)}
                    onClick={() => toggle(s.id)} className="absolute top-1 left-0 z-10 rounded p-1 focus-visible:ring-2 focus-visible:ring-ring">
                    {collapsed.has(s.id) ? <ChevronRightIcon size={16} /> : <ChevronDownIcon size={16} />}
                  </button>
                )}
                <button type="button" aria-pressed={!deliverySelected && s.id === selected?.id} onClick={() => select(s.id)}
                  className="grid w-full grid-cols-[44%_1fr] items-center rounded border border-transparent py-1 pr-1 text-left text-small hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring aria-pressed:border-border aria-pressed:bg-muted">
                  <span className={`min-w-0 pr-2 ${labelPadding(s, children.has(s.id))}`}>
                    <span className="block break-words">{label(s)}{s.source && <> · <SafeText>{s.source}</SafeText></>}</span>
                    <span className="block text-caption text-muted-foreground">{s.operation === "provider" && "Inline · "}{s.cached === true && "Cached · "}{s.role && `${words(s.role)} · `}{words(s.outcome)} · {time(s.duration_us)}</span>
                  </span>
                  <span aria-hidden="true" className="relative h-4 overflow-hidden rounded-sm bg-background ring-1 ring-border">
                    <span className={`absolute top-1/2 h-2 min-w-px -translate-y-1/2 rounded-sm ${s.operation === "provider" ? "bg-observing" : "bg-info"}`} style={segment(s.start_us,s.start_us+s.duration_us,scale)} />
                    {marker && <i className="absolute inset-y-0 border-l border-foreground/60" style={marker} />}
                  </span>
                </button>
                </div>
              </React.Fragment>
            ))}
          </div>
        )}
        {delivery && <button type="button" aria-pressed={deliverySelected} onClick={() => select(-1)}
          className="grid w-full grid-cols-[44%_1fr] items-center rounded border border-transparent p-1 aria-pressed:border-border aria-pressed:bg-muted text-left text-small font-semibold focus-visible:ring-2 focus-visible:ring-ring">
          <span>{deliveryTitle} · {time(delivery.end_us)}</span>
          <span aria-hidden="true" className="relative h-4"><i className="absolute top-1 h-2 min-w-px bg-info" style={segment(delivery.start_us,delivery.end_us,scale)} />
            <i className="absolute top-1 h-2 w-2 -translate-x-1/2 rotate-45 bg-foreground" style={marker ?? undefined} /></span>
        </button>}
        {delivery && deliverySelected && <div className="space-y-2 text-small"><p>Start {time(delivery.start_us)} · Finish {time(delivery.end_us)} · Elapsed {time(delivery.end_us-delivery.start_us)}</p><TimingJson title={deliveryTitle} value={delivery}/></div>}
        {selected && !deliverySelected && (
          <div className="space-y-1 border-t pt-2 text-small">
            <div className="font-semibold">{label(selected)}{selected.source && <> · <SafeText>{selected.source}</SafeText></>}</div>
            <p>Start {time(selected.start_us)} · Finish {time(selected.start_us + selected.duration_us)} · Elapsed {time(selected.duration_us)}</p>
            <p>Outcome {words(selected.outcome)}{selected.role && ` · ${words(selected.role)}`}{selected.cached && " · cached"}{selected.fail_mode && ` · fail ${selected.fail_mode}`}</p>
            {selected.role === "shared_wait" && <p className="text-small text-muted-foreground">This query joined an existing resolution. The bar covers its own wait.</p>}
            {selected.fail_mode && ["timeout", "error", "unknown", "rejected"].includes(selected.outcome) && (
              <p className="text-small text-muted-foreground">{selected.fail_mode === "closed" ? "The provider’s failure policy blocks the query on this result." : "The provider’s failure policy lets the query continue on this result."}</p>
            )}
            <TimingJson title={label(selected)} value={selected} />
          </div>
        )}
      </div>
    </Panel>{record.async_waterfall && <AsyncWaterfall trace={record.async_waterfall} />}</>
  );
}
