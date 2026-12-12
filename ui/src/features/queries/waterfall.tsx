import * as React from "react";
import { ChevronDownIcon, ChevronRightIcon } from "lucide-react";
import { AsyncWaterfall } from "./async-waterfall";
import { resolverRaces, rowOutcome, words, type ResolverRace, type Span } from "./waterfall-outcomes";
import { Axis, axisLimit, markerPosition, segment, time, TimingJson } from "./timing-axis";
import { Panel } from "@/components/patterns/page";
import { SafeText } from "@/components/patterns/text";
import { escapeControl } from "@/lib/text";
import type { LogDetail } from "./evidence";

const LABELS = new Map(Object.entries({
  admission: "Admission and profile", query_filter: "Query filter", answer_cache: "Answer cache",
  resolution: "DNS resolution", upstream_attempt: "Upstream attempt", provider: "Lookup provider",
  response_checks: "Response checks", firewall: "Firewall", reply: "Build reply",
}));
const GROUPS = ["Request handling", "Upstream DNS", "Inline lookup providers", "Reply to client"];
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

function deliveryDescription(proto: string, outcome: string) {
  if (outcome === "http_handoff") return "First body frame handed to HTTP";
  if (outcome === "failed" || outcome === "cancelled") {
    const phases: Record<string, string> = { udp: "UDP delivery", tcp: "TCP delivery", dot: "DoT delivery", doh: "HTTP response handoff" };
    return phases[proto] ?? "Reply delivery";
  }
  if (proto === "udp") return "UDP socket accepted";
  if (proto === "tcp") return "TCP write flushed";
  if (proto === "dot") return "DoT write flushed";
  return "Send completed";
}

function SpanDetails({ span, race }: { readonly span: Span; readonly race?: ResolverRace }) {
  return <section aria-label="Selected operation details" className="waterfall-detail">
    <div><strong>{label(span)}{span.source && <> · <SafeText>{span.source}</SafeText></>}</strong>
      <p>Start {time(span.start_us)} · Finish {time(span.start_us + span.duration_us)} · Elapsed {time(span.duration_us)}</p>
      <p>Outcome {words(span.outcome)}{span.role && ` · ${words(span.role)}`}{span.cached && " · cached"}{span.operation === "provider" && span.cached === false && " · uncached"}{span.fail_mode && ` · fail ${span.fail_mode}`}</p>
      {race && <p>{span.id === race.winner.id ?
        <>This resolver supplied the group's answer. The edge stopped waiting on <SafeText>{race.stopped.source || "the other resolver"}</SafeText>.</> :
        <>The edge stopped waiting when <SafeText>{race.winner.source || "another resolver"}</SafeText> answered.</>}</p>}
      {span.role === "shared_wait" && <p>This query joined an existing resolution. The bar covers its own wait.</p>}
      {span.fail_mode && ["timeout", "error", "unknown", "rejected"].includes(span.outcome) &&
        <p>{span.fail_mode === "closed" ? "The provider's failure policy blocks the query on this result." : "The provider's failure policy lets the query continue on this result."}</p>}
    </div>
    <TimingJson title={label(span)} value={span} />
  </section>;
}

function SpanRow({ span: s, race, depth, hasChildren, collapsed, selected, onToggle, onSelect, scale, marker }: {
  readonly span: Span;
  readonly race?: ResolverRace;
  readonly depth: number;
  readonly hasChildren: boolean;
  readonly collapsed: boolean;
  readonly selected: boolean;
  readonly onToggle: () => void;
  readonly onSelect: () => void;
  readonly scale: number;
  readonly marker?: React.CSSProperties;
}) {
  const sourceFirst = s.source && ["upstream_attempt", "provider"].includes(s.operation);
  const detailId = React.useId();
  const outcome = rowOutcome(s, race);
  const name = s.source ? `${label(s)} · ${escapeControl(s.source)}` : label(s);
  const role = race && s.role ? ` · ${words(s.role)}` : "";
  return <>
    <div className="waterfall-operation" data-parent={hasChildren || undefined} data-nested={depth > 0 || undefined}
      style={{ "--waterfall-indent": `${Math.min(depth, 3) * 0.8}rem` } as React.CSSProperties}>
      {hasChildren && <button type="button" aria-label={toggleLabel(s, collapsed)}
        aria-expanded={!collapsed} onClick={onToggle} className="waterfall-toggle">
        {collapsed ? <ChevronRightIcon size={14} /> : <ChevronDownIcon size={14} />}
      </button>}
      <button type="button" aria-pressed={selected} aria-controls={detailId}
        aria-label={`${name} ${outcome}${role} · ${time(s.duration_us)}`} onClick={onSelect} className="waterfall-row waterfall-grid">
        <span className="waterfall-label" data-source-first={sourceFirst || undefined}>
          {sourceFirst ? <SafeText>{s.source}</SafeText> :
            <>{label(s)}{s.source && <> · <SafeText>{s.source}</SafeText></>}</>}
          {" "}<span className="waterfall-meta" data-timeout={s.operation === "provider" && s.outcome === "timeout" || undefined}>{outcome}</span>
        </span>
        <span aria-hidden="true" className="waterfall-lane">
          <i className={`waterfall-bar ${s.operation === "provider" ? "text-observing" : "text-info"} ${s.outcome === "cancelled" ? "waterfall-cancelled" : ""}`}
            style={segment(s.start_us, s.start_us + s.duration_us, scale)} />
          {marker && <i className="waterfall-finish" style={marker} />}
        </span>
        <span className="waterfall-value">{time(s.duration_us)}</span>
      </button>
    </div>
    <div id={detailId} aria-live="polite">{selected && <SpanDetails span={s} race={race} />}</div>
  </>;
}

export function Waterfall({ record }: { readonly record: LogDetail }) {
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
  const sections = new Map<string, { span: Span; depth: number }[]>();
  function addChildren(parent: number | null, depth: number, section?: string) {
    for (const s of (children.get(parent) ?? []).sort((a, b) => a.start_us - b.start_us)) {
      const heading = section ?? group(s);
      const bucket = sections.get(heading) ?? [];
      bucket.push({ span: s, depth });
      sections.set(heading, bucket);
      if (!collapsed.has(s.id)) addChildren(s.id, depth + 1, heading);
    }
  }
  addChildren(null, 0);
  const races = resolverRaces(trace, children);
  const selected = [...sections.values()].flat().find(row => row.span.id === selectedId)?.span;
  const toggle = (id: number) => collapse((old) => {
    const next = new Set(old);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    return next;
  });
  const delivery = trace.delivery;
  const scale = axisLimit(delivery?.end_us ?? total);
  const deliveryLabels = { sent: "Answer sent by the edge", failed: "Send failed", cancelled: "Delivery cancelled", http_handoff: "Response handed to HTTP" };
  const deliveryTitle = delivery ? deliveryLabels[delivery.outcome] : "Edge processing complete";
  const tones = {
    sent: "bg-ok-surface text-ok-foreground", failed: "bg-critical-surface text-critical-foreground",
    cancelled: "bg-attention-surface text-attention-foreground", http_handoff: "bg-info-surface text-info-foreground",
  };
  const deliveryTone = delivery ? tones[delivery.outcome] : "bg-muted text-foreground";
  const deliverySelected = Boolean(delivery && selectedId === -1);
  const marker = delivery ? markerPosition(delivery.end_us, scale) : undefined;
  const deliveryText = delivery && deliveryDescription(record.proto, delivery.outcome);
  const answer = record.decision === "allow" && record.rcode === "NOERROR" && record.answers[0];
  return <>
    <Panel title="Request waterfall" description="Upstream DNS and inline checks share the edge's request clock.">
      <div className="waterfall" data-delivery={delivery?.outcome}>
        <div className={`mb-2 flex flex-wrap items-center justify-between gap-2 rounded-md px-3 py-2 ${deliveryTone}`}>
          <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
            <strong className="flex items-center gap-2 text-body"><i aria-hidden className="size-2 rounded-full bg-current" />{deliveryTitle}</strong>
            <span className="text-small">{answer && <><SafeText>{answer}</SafeText>{record.answers.length > 1 && ` +${record.answers.length - 1}`} · </>}
              <SafeText>{record.rcode}</SafeText> · {record.proto.toUpperCase()}</span>
          </div>
          <strong className="text-title font-semibold tracking-tight tabular-nums">{time(delivery?.end_us ?? total)}</strong>
        </div>
        {trace.truncated && <p className="text-small text-attention-foreground">Partial trace. Some operations or source names were omitted.</p>}
        {!trace.spans.length && <p className="text-small">No operations retained.</p>}
        {(trace.spans.length > 0 || delivery) && <Axis origin="Since the edge got the request" scale={scale} column="Duration" />}
        {GROUPS.map(heading => {
          const spans = sections.get(heading) ?? [];
          const showDelivery = heading === "Reply to client" && delivery;
          if (!spans.length && !showDelivery) return null;
          return <React.Fragment key={heading}>
            <div className="waterfall-group">{heading}
              {heading === "Inline lookup providers" && <span className="waterfall-meta font-normal">Edge waits for these checks</span>}
            </div>
            {spans.map(({ span, depth }) =>
              <SpanRow key={span.id} span={span} race={races.get(span.id)} depth={depth}
                hasChildren={children.has(span.id)} collapsed={collapsed.has(span.id)} selected={selected?.id === span.id}
                onToggle={() => toggle(span.id)} onSelect={() => select(selectedId === span.id ? undefined : span.id)} scale={scale} marker={marker} />)}
            {showDelivery && <button type="button" aria-pressed={deliverySelected} onClick={() => select(deliverySelected ? undefined : -1)}
              aria-label={`${deliveryTitle} · ${deliveryText} · Elapsed ${time(showDelivery.end_us - showDelivery.start_us)} · Finished +${time(showDelivery.end_us)}`} className="waterfall-row">
              <span className="waterfall-grid">
                <span className="waterfall-label">{deliveryText}</span>
                <span aria-hidden="true" className="waterfall-lane"><i className="waterfall-bar waterfall-delivery-bar" style={segment(showDelivery.start_us, showDelivery.end_us, scale)} /><i className="waterfall-finish" style={marker} /></span>
                <span className="waterfall-value">{time(showDelivery.end_us - showDelivery.start_us)}</span>
              </span>
              <span className="waterfall-grid waterfall-milestone font-semibold">
                <span className="waterfall-label">{deliveryTitle}</span>
                <span aria-hidden="true" className="waterfall-lane"><i className="waterfall-finish" style={marker} /><i className="waterfall-diamond" style={marker} /></span>
                <span className="waterfall-value">+{time(showDelivery.end_us)}</span>
              </span>
            </button>}
          </React.Fragment>;
        })}
        {!selected && !deliverySelected && (trace.spans.length > 0 || delivery) && <p className="waterfall-hint">Select an operation to inspect its timing and recorded JSON.</p>}
        <div aria-live="polite">
          {delivery && deliverySelected && <div className="waterfall-detail">
            <div><strong>{deliveryText}</strong><p>Start {time(delivery.start_us)} · Finish {time(delivery.end_us)} · Elapsed {time(delivery.end_us - delivery.start_us)}</p></div>
            <TimingJson title={deliveryTitle} value={delivery} />
          </div>}
        </div>
      </div>
    </Panel>
    {record.async_waterfall && <AsyncWaterfall trace={record.async_waterfall} />}
  </>;
}
