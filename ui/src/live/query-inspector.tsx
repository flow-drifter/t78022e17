import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowUpRight,
  Download,
  Globe,
  Layers,
  Radar,
  Router,
  SearchCheck,
  ShieldCheck,
  X,
} from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { client, saveBlob, unwrap } from "@/api/http";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import type {
  Coverage,
  DecodedMessage,
  DnssecResult,
  EdgeView,
  Explanation,
  LogDetail,
} from "@/api/types";
import { asReason, reasonWords } from "@/features/queries/reason";
import { resolverRaces, rowOutcome, words, type Span } from "@/features/queries/waterfall-outcomes";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { displayValue, escapeControl } from "@/lib/text";
import {
  ActionHint,
  FactList,
  Identity,
  LinkRow,
  Note,
  Panels,
  QuickActions,
  Section,
  State,
  type FactRow,
} from "../../console/primitives";
import { fmt, names, type Go, type LiveFilters, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { LivePermanentRule } from "./permanent-rule";
import { LiveTemporaryAllow, QueryGrantsSection, type ExistingGrantFeedback } from "./temporary-allow";

const OPERATIONS: Record<string, string> = {
  admission: "Admission and profile",
  query_filter: "Query filter",
  answer_cache: "Answer cache",
  resolution: "DNS resolution",
  upstream_attempt: "Upstream attempt",
  response_checks: "Response checks",
  firewall: "Firewall",
  reply: "Build reply",
  provider: "Lookup provider",
};

const SELECTION_LABELS: Record<string, string> = {
  network_profile: "Network profile",
  group_profile: "Client group profile",
  groups_include_network: "Group and network profile",
  device_tag: "Device tag profile",
  routed_network: "Routed network profile",
  named_network: "Named network profile",
  named_group: "Named group profile",
  named_tag: "Named tag profile",
};

function formatUs(us: number): string {
  if (us < 1000) return `${Math.round(us)} µs`;
  return `${(us / 1000).toLocaleString("en-US", { maximumFractionDigits: 2 })} ms`;
}

function decisionToneFor(decision: string): string {
  if (decision === "block") return "red";
  if (decision === "allow") return "green";
  if (decision === "rewrite") return "blue";
  return "amber";
}

function spanTone(s: Span): string {
  if (s.operation === "provider") return "inline";
  return s.parent != null ? "nested" : "";
}

function spanTitle(s: Span, providerNames: ReadonlyMap<string, string>): string {
  const src = s.source ?? "";
  if (s.operation === "provider") {
    return escapeControl((src && providerNames.get(src)) || src || "Lookup provider");
  }
  if (s.operation === "upstream_attempt") return escapeControl(src || "Upstream");
  return OPERATIONS[s.operation] ?? words(s.operation);
}

function totalDurationUs(detail: LogDetail): number {
  const deliveryEnd = detail.trace?.delivery?.end_us ?? 0;
  const usObj = detail.us as { total?: unknown } | null | undefined;
  const usTotal = usObj && typeof usObj.total === "number" && usObj.total > 0 ? usObj.total : 0;
  const maxSpan = (detail.trace?.spans ?? []).reduce((m, s) => Math.max(m, s.start_us + s.duration_us), 0);
  return Math.max(1, deliveryEnd, usTotal, maxSpan);
}

type DeliveryOutcome = NonNullable<NonNullable<LogDetail["trace"]>["delivery"]>["outcome"];

function deliveryPresentation(outcome: DeliveryOutcome): { title: string; outcome?: string; tone: string } {
  switch (outcome) {
    case "http_handoff":
      return { title: "HTTP handoff", tone: "sent" };
    case "failed":
      return { title: "Reply failed", outcome: "failed", tone: "warn" };
    case "cancelled":
      return { title: "Reply cancelled", outcome: "cancelled", tone: "warn" };
    case "sent":
    default:
      return { title: "Answer sent", tone: "sent" };
  }
}

function formatOffsetUs(us: number): string {
  return us < 0 ? `-${formatUs(-us)}` : `+${formatUs(us)}`;
}

function TimingRow({
  title,
  outcome,
  start,
  end,
  scale,
  origin = 0,
  tone = "",
  wait,
}: Readonly<{
  title: string;
  outcome?: string;
  start: number;
  end: number;
  scale: number;
  origin?: number;
  tone?: string;
  wait?: number;
}>) {
  const safeScale = Math.max(1, scale);
  const pos = (us: number) => `${Math.min(100, Math.max(0, (100 * (us - origin)) / safeScale))}%`;
  const widthOf = (us: number) => `${Math.min(100, Math.max(0, (100 * us) / safeScale))}%`;
  const dur = Math.max(0, end - start);
  return (
    <details className={"timing-row " + tone}>
      <summary>
        <span>
          <strong>{title}</strong>
          {outcome && <small>{outcome}</small>}
        </span>
        <span className="timing-track" aria-hidden>
          {wait != null && wait < start && <i style={{ left: pos(wait), width: widthOf(start - wait) }} />}
          <b style={{ left: `min(calc(100% - 2px), ${pos(start)})`, width: widthOf(dur) }} />
        </span>
        <span>{formatUs(dur)}</span>
      </summary>
      <div className="timing-detail">
        Start {formatOffsetUs(start)} · Finish {formatOffsetUs(end)} ({Math.round(dur)} µs)
      </div>
    </details>
  );
}

function LiveQueryTimeline({
  detail,
  providerNames,
}: Readonly<{
  detail: LogDetail;
  providerNames: ReadonlyMap<string, string>;
}>) {
  const trace = detail.trace ?? null;
  const asyncWf = detail.async_waterfall ?? null;
  const total = totalDurationUs(detail);

  const races = useMemo(() => {
    if (!trace) return new Map<number, ReturnType<typeof resolverRaces> extends Map<number, infer V> ? V : never>();
    const children = new Map<number | null, Span[]>();
    for (const s of trace.spans) {
      const key = s.parent ?? null;
      const list = children.get(key) ?? [];
      list.push(s);
      children.set(key, list);
    }
    return resolverRaces(trace, children);
  }, [trace]);

  function downloadTimeline() {
    // Preserve exact server trace and async_waterfall objects without mutation or fabrication.
    const payload = {
      id: detail.id,
      ts: detail.ts,
      trace: detail.trace ?? null,
      async_waterfall: detail.async_waterfall ?? null,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    saveBlob(blob, `picket-timeline-${detail.id}.json`);
  }

  const groups: readonly [string, readonly string[]][] = [
    ["Request handling", ["admission", "query_filter", "answer_cache"]],
    ["Upstream DNS", ["resolution", "upstream_attempt"]],
    ["Inline lookup providers", ["provider"]],
    ["Reply to client", ["response_checks", "firewall", "reply"]],
  ];
  const knownOps = new Set<string>(groups.flatMap(([, ops]) => [...ops]));
  const otherSpans = trace ? trace.spans.filter((s) => !knownOps.has(s.operation)) : [];

  const asyncSpans = asyncWf?.spans ?? [];
  const asyncOrigin = Math.min(0, ...asyncSpans.map((s) => s.start_us ?? 0));
  const asyncScale = Math.max(
    1,
    ...asyncSpans.map((s) => Math.max(s.queued_us ?? 0, s.start_us ?? 0, s.end_us ?? 0) - asyncOrigin),
  );

  return (
    <div className="waterfall">
      <section className="section" aria-label="Request waterfall">
        <fieldset
          className={"timing-total " + decisionToneFor(detail.decision)}
          aria-label={names[detail.decision] ?? escapeControl(detail.decision)}
        >
          <span>Request duration</span>
          <strong>{formatUs(total)}</strong>
        </fieldset>
        {!trace ? (
          <p>No request waterfall trace was captured for this query.</p>
        ) : (
          <>
            <div className="timing-axis">
              <span>Edge request</span>
              <span>
                <b>0 µs</b>
                <b>{formatUs(total)}</b>
              </span>
              <span>Duration</span>
            </div>
            {groups.map(([heading, ops]) => {
              const rows = trace.spans.filter((s) => ops.includes(s.operation));
              const send = heading === "Reply to client" ? trace.delivery : null;
              const delivery = send ? deliveryPresentation(send.outcome) : null;
              if (rows.length === 0 && !send) return null;
              return (
                <div key={heading} className="timing-group">
                  <h4>{heading}</h4>
                  {rows.map((s) => (
                    <TimingRow
                      key={s.id}
                      title={spanTitle(s, providerNames)}
                      outcome={[
                        (s.operation === "resolution" || s.operation === "answer_cache") && s.source
                          ? escapeControl(s.source)
                          : null,
                        rowOutcome(s, races.get(s.id)),
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                      start={s.start_us}
                      end={s.start_us + s.duration_us}
                      scale={total}
                      tone={spanTone(s)}
                    />
                  ))}
                  {send && delivery && (
                    <TimingRow
                      title={delivery.title}
                      outcome={delivery.outcome}
                      start={send.start_us}
                      end={send.end_us}
                      scale={total}
                      tone={delivery.tone}
                    />
                  )}
                </div>
              );
            })}
            {otherSpans.length > 0 && (
              <div className="timing-group">
                <h4>Other</h4>
                {otherSpans.map((s) => (
                  <TimingRow
                    key={s.id}
                    title={spanTitle(s, providerNames)}
                    outcome={rowOutcome(s, races.get(s.id))}
                    start={s.start_us}
                    end={s.start_us + s.duration_us}
                    scale={total}
                    tone={spanTone(s)}
                  />
                ))}
              </div>
            )}
            {trace.truncated && (
              <Note severity="warning" title="Request trace truncated">
                <p>This edge request trace reached its span limit and was truncated.</p>
              </Note>
            )}
          </>
        )}
      </section>

      <Section title="Background lookups" action={<small>Core · Async</small>}>
        {asyncSpans.length === 0 && !asyncWf?.truncated ? (
          <p>No asynchronous lookup timings were recorded for this query.</p>
        ) : (
          <>
            {asyncWf?.truncated && (
              <Note severity="warning" title="Background trace truncated">
                <p>Core truncated the asynchronous lookup waterfall for this query.</p>
              </Note>
            )}
            {asyncSpans.map((s, idx) => {
              const label = escapeControl(providerNames.get(s.provider) ?? s.provider);
              const meta = [
                words(s.outcome),
                s.shared ? "shared" : null,
                s.prior_failures > 0 ? `${fmt(s.prior_failures)} prior failures` : null,
              ]
                .filter(Boolean)
                .join(" · ");
              if (s.queued_us == null || s.start_us == null || s.end_us == null) {
                return (
                  <p key={`${s.provider}:${idx}`}>
                    <strong>{label}</strong> · {meta}
                  </p>
                );
              }
              let queueNote = "";
              if (s.queued_us < s.start_us) {
                queueNote = `Queued ${formatUs(s.start_us - s.queued_us)} · `;
              } else if (s.start_us < s.queued_us) {
                queueNote = `Joined in-flight (started ${formatOffsetUs(s.start_us)}, joined ${formatOffsetUs(s.queued_us)}) · `;
              }
              return (
                <div className="timing-group" key={`${s.provider}:${idx}`}>
                  <TimingRow
                    title={label}
                    outcome={meta}
                    start={s.start_us}
                    end={s.end_us}
                    wait={s.queued_us < s.start_us ? s.queued_us : undefined}
                    origin={asyncOrigin}
                    scale={asyncScale}
                    tone="async"
                  />
                  <small>
                    {queueNote}Finished {formatOffsetUs(s.end_us)}
                  </small>
                </div>
              );
            })}
          </>
        )}
      </Section>

      <QuickActions>
        <ActionHint hint="Download this query's exact edge trace and asynchronous lookup waterfall as JSON.">
          <button type="button" className="action secondary" onClick={downloadTimeline}>
            <Download /> Export timeline
          </button>
        </ActionHint>
      </QuickActions>
    </div>
  );
}

function keyedEntries<T>(items: readonly T[], baseKey: (item: T) => string): Array<{ key: string; item: T }> {
  const counts = new Map<string, number>();
  return items.map((item) => {
    const base = baseKey(item);
    const seen = counts.get(base) ?? 0;
    counts.set(base, seen + 1);
    return { key: seen === 0 ? base : `${base}#${seen}`, item };
  });
}

function DecodedMessageSection({
  title,
  message,
  records,
  flagged,
  note,
}: Readonly<{
  title: string;
  message: DecodedMessage | null | undefined;
  records: readonly string[];
  flagged: ReadonlySet<string>;
  note?: string;
}>) {
  const show = (t: string) => displayText(t, flagged);
  const rrKey = (rr: DecodedMessage["answer"][number]) => `${rr.name}|${rr.type}|${rr.ttl}|${rr.data}`;
  const answers = message ? keyedEntries(message.answer, rrKey) : [];
  const authorities = message ? keyedEntries(message.authority, rrKey) : [];
  const additionals = message ? keyedEntries(message.additional, rrKey) : [];
  const rawLines = !message ? keyedEntries(records, (line) => line) : [];
  return (
    <Section title={title}>
      {note && <p>{note}</p>}
      {message && (
        <>
          <FactList
            rows={[
              { label: "Response code", value: escapeControl(message.rcode) },
              { label: "Flags", value: message.flags.join(", ") || "—" },
              ...(message.complete ? [] : [{ label: "Decoded", value: "Incomplete message" }]),
            ]}
          />
          {answers.length > 0 && (
            <div className="dns-records">
              {answers.map(({ key, item: rr }) => (
                <code key={key} className="rule">
                  {show(rr.name)} {rr.ttl} {escapeControl(rr.type)} {show(rr.data)}
                </code>
              ))}
            </div>
          )}
          {authorities.length > 0 && (
            <details>
              <summary>Authority records ({fmt(authorities.length)})</summary>
              {authorities.map(({ key, item: rr }) => (
                <code key={key} className="rule">
                  {show(rr.name)} {rr.ttl} {escapeControl(rr.type)} {show(rr.data)}
                </code>
              ))}
            </details>
          )}
          {additionals.length > 0 && (
            <details>
              <summary>Additional records ({fmt(additionals.length)})</summary>
              {additionals.map(({ key, item: rr }) => (
                <code key={key} className="rule">
                  {show(rr.name)} {rr.ttl} {escapeControl(rr.type)} {show(rr.data)}
                </code>
              ))}
            </details>
          )}
        </>
      )}
      {!message && rawLines.length > 0 && (
        <div className="dns-records">
          {rawLines.map(({ key, item: line }) => (
            <code key={key} className="rule">
              {show(line)}
            </code>
          ))}
        </div>
      )}
      {!message && records.length === 0 && <p>No DNS records captured.</p>}
    </Section>
  );
}

function BundleHeadExplain({
  bundleId,
  name,
  recordedHead,
  qtype,
  clientMac,
  sourceAddr,
  tags,
}: Readonly<{
  bundleId: string;
  name: string;
  recordedHead: string | null | undefined;
  qtype: string;
  clientMac: string | null | undefined;
  sourceAddr: string;
  tags: string | null | undefined;
}>) {
  const [mode, setMode] = useState<"idle" | "recorded" | "current">("idle");
  const headParam = mode === "recorded" ? (recordedHead ?? undefined) : undefined;

  const explainQuery = useQuery({
    queryKey: [
      "bundle-explain",
      bundleId,
      name,
      headParam ?? "current",
      qtype,
      clientMac ?? "",
      sourceAddr,
      tags ?? "",
    ],
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/bundles/{id}/explain", {
          params: {
            path: { id: bundleId },
            query: {
              name,
              ...(headParam ? { head: headParam } : {}),
              ...(qtype ? { qtype } : {}),
              ...(clientMac ? { client: clientMac } : {}),
              ...(sourceAddr ? { source_addr: sourceAddr } : {}),
              ...(tags ? { tags } : {}),
            },
          },
          signal,
        }),
      ),
    enabled: mode !== "idle",
    retry: false,
  });

  const gone =
    explainQuery.error instanceof ApiError &&
    (explainQuery.error.status === 410 || explainQuery.error.code === "version_not_retained");

  return (
    <div className="bundle-explain">
      <div className="live-banner-actions">
        {recordedHead && (
          <button
            type="button"
            className="action secondary"
            onClick={() => setMode(mode === "recorded" ? "idle" : "recorded")}
          >
            <SearchCheck size={15} /> Explain at recorded head ({escapeControl(recordedHead.slice(0, 12))})
          </button>
        )}
        <button
          type="button"
          className="action secondary"
          onClick={() => setMode(mode === "current" ? "idle" : "current")}
        >
          <SearchCheck size={15} /> Check current feeds
        </button>
      </div>
      {mode !== "idle" && explainQuery.isPending && <p>Checking bundle {escapeControl(bundleId)}…</p>}
      {mode !== "idle" && gone && (
        <Note severity="warning" title="Historical bundle version no longer retained">
          <p>
            Core no longer keeps bundle version {escapeControl((recordedHead ?? "").slice(0, 16))}. You can still
            check current feeds without modifying the recorded decision.
          </p>
        </Note>
      )}
      {mode !== "idle" && explainQuery.error && !gone && (
        <Note severity="warning" title="Could not explain bundle">
          <p>{errorMessage(explainQuery.error)}</p>
        </Note>
      )}
      {mode !== "idle" && explainQuery.data && <ExplainResultView data={explainQuery.data} />}
    </div>
  );
}

function formatOutcome(outcome: unknown): string {
  if (typeof outcome === "string") return escapeControl(outcome);
  return displayValue(outcome);
}

function ExplainResultView({ data }: Readonly<{ data: Explanation }>) {
  const rep = data.represents;
  const repLabel =
    rep.kind === "head"
      ? `Recorded head ${escapeControl((rep.head ?? "").slice(0, 16))}`
      : "Current feeds";
  return (
    <div className="rule-check">
      <FactList
        rows={[
          { label: "Evaluated against", value: repLabel },
          { label: "Result", value: formatOutcome(data.outcome) },
          ...(data.step ? [{ label: "Step", value: escapeControl(data.step) }] : []),
        ]}
      />
      {data.matches.length === 0 && <p>No rules in this bundle matched.</p>}
      {data.matches.map((m, i) => (
        <div key={`${m.feed}:${m.line ?? "none"}:${i}`}>
          <small>
            {escapeControl(m.feed)}
            {m.line != null ? ` · line ${fmt(m.line)}` : ""} ({formatOutcome(m.role)})
          </small>
          <code className="rule">{escapeControl(m.rule)}</code>
        </div>
      ))}
    </div>
  );
}

function DnssecQuerySection({
  answerId,
  flagged,
}: Readonly<{
  answerId: string | null | undefined;
  flagged: ReadonlySet<string>;
}>) {
  const [expanded, setExpanded] = useState<{ answerId: string; id: number } | null>(null);
  const expandedId = answerId && expanded?.answerId === answerId ? expanded.id : null;

  const listQuery = useQuery({
    // Key position [1] === "all" ensures live `dnssec` events refresh this lookup.
    queryKey: [...qk.dnssecResults, "all", "by-answer", answerId ?? ""],
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/dnssec/results", {
          params: { query: { answer_id: answerId ?? undefined, limit: 10 } },
          signal,
        }),
      ),
    enabled: Boolean(answerId),
  });

  const matched: DnssecResult | undefined = useMemo(
    () => (answerId ? listQuery.data?.items.find((r) => r.answer_id === answerId) : undefined),
    [answerId, listQuery.data],
  );

  const detailQuery = useQuery({
    queryKey: qk.dnssecResult(expandedId ?? 0),
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/dnssec/results/{id}", {
          params: { path: { id: expandedId ?? 0 } },
          signal,
        }),
      ),
    enabled: expandedId !== null,
  });

  if (!answerId) return null;

  const expandedData = detailQuery.data?.answer_id === answerId ? detailQuery.data : undefined;
  const shown = expandedData ?? matched;
  return (
    <Section title="DNSSEC validation">
      {listQuery.isPending && <p>Checking DNSSEC validation results…</p>}
      {listQuery.error && <p>Could not load DNSSEC results: {errorMessage(listQuery.error)}</p>}
      {!listQuery.isPending && !listQuery.error && !shown && (
        <p>No retained DNSSEC validation result matches answer {escapeControl(answerId)}.</p>
      )}
      {shown && (
        <>
          <FactList
            rows={[
              { label: "Outcome", value: escapeControl(shown.outcome) },
              { label: "Validated at", value: timestamp(shown.at) },
              ...(shown.ede != null
                ? [
                    {
                      label: "Extended DNS Error",
                      value: shown.ede_text
                        ? `EDE ${shown.ede} (${displayText(shown.ede_text, flagged)})`
                        : `EDE ${shown.ede}`,
                    },
                  ]
                : []),
              ...(shown.group ? [{ label: "Validator group", value: escapeControl(shown.group) }] : []),
              ...(shown.zone ? [{ label: "Zone", value: displayText(shown.zone, flagged) }] : []),
              ...(shown.proof ? [{ label: "Proof error", value: displayText(shown.proof, flagged) }] : []),
            ]}
          />
          {expandedId === null && (
            <button
              type="button"
              className="text-link"
              onClick={() => setExpanded({ answerId, id: shown.id })}
            >
              Load full validation record <ShieldCheck size={14} />
            </button>
          )}
          {detailQuery.error && <p>{errorMessage(detailQuery.error)}</p>}
        </>
      )}
    </Section>
  );
}

function formatQueryDeviceContext(ctx: NonNullable<LogDetail["device_context"]>): string {
  return escapeControl(
    [
      ctx.name ?? ctx.mac,
      ctx.network,
      ctx.essid ?? ctx.port_name,
      typeof ctx.location === "string" ? ctx.location : null,
    ]
      .filter(Boolean)
      .join(" · "),
  );
}

function buildQueryContextFacts(
  detail: LogDetail,
  edge: { id?: string; name?: string } | undefined,
): FactRow[] {
  const { context } = detail;
  const selectionReason = context.profile_selection.reason;
  const selectionLabel = selectionReason
    ? (SELECTION_LABELS[selectionReason] ?? escapeControl(selectionReason))
    : "None recorded";
  const rows: FactRow[] = [
    { label: "Gateway", value: escapeControl(edge?.name || detail.edge) },
    { label: "Listener", value: escapeControl(context.profile_selection.listener || detail.listener) },
    { label: "Protocol", value: escapeControl(detail.proto.toUpperCase()) },
    { label: "Profile", value: detail.profile ? escapeControl(detail.profile) : "None" },
    { label: "Profile selection", value: selectionLabel },
    { label: "Source address", value: escapeControl(detail.source_addr) },
  ];
  if (detail.device) rows.push({ label: "Device MAC", value: escapeControl(detail.device) });
  if (detail.device_id) rows.push({ label: "Controller device ID", value: escapeControl(detail.device_id) });
  if (detail.assignment) rows.push({ label: "Assignment ID", value: escapeControl(detail.assignment) });
  if (detail.refusal) rows.push({ label: "Profile refusal", value: escapeControl(detail.refusal) });
  if (detail.device_context) {
    rows.push({
      label: "Device context at query time",
      value: formatQueryDeviceContext(detail.device_context),
    });
  }
  const edgeCfg = context.policy.edge_config ?? context.policy.edge_config_recorded;
  if (edgeCfg) rows.push({ label: "Edge configuration", value: escapeControl(edgeCfg.slice(0, 16)) });
  return rows;
}

function QueryAttributionBlock({ attr }: Readonly<{ attr: NonNullable<LogDetail["attribution"]> }>) {
  const attrWarning =
    attr.self_check === "mismatch" || attr.state === "unavailable" || attr.state === "incomplete";
  const selfCheckLabel = attr.self_check_reason
    ? `${escapeControl(attr.self_check)} (${escapeControl(attr.self_check_reason)})`
    : escapeControl(attr.self_check);

  return (
    <>
      <FactList
        rows={[
          { label: "Attribution state", value: escapeControl(attr.state) },
          { label: "Attribution self-check", value: selfCheckLabel },
        ]}
      />
      {attrWarning && (
        <Note
          severity="warning"
          title={
            attr.self_check === "mismatch"
              ? "Attribution self-check mismatch"
              : "Attribution incomplete or unavailable"
          }
        >
          <p>
            State: {escapeControl(attr.state)} · Self-check: {selfCheckLabel}.
          </p>
        </Note>
      )}
      {attr.unavailable.length > 0 && (
        <details open>
          <summary>Unavailable attribution inputs ({fmt(attr.unavailable.length)})</summary>
          {attr.unavailable.map((u, i) => (
            <p key={`${u.bundle}:${u.head}:${i}`}>
              <strong>{escapeControl(u.bundle)}</strong> ({escapeControl(u.head.slice(0, 16))}) ·{" "}
              {escapeControl(u.reason)}
            </p>
          ))}
        </details>
      )}
      {attr.matches.length > 0 ? (
        <details open>
          <summary>Attributed rules ({fmt(attr.matches.length)})</summary>
          {attr.matches.map((m, i) => (
            <div key={`${m.feed}:${m.line ?? "none"}:${i}`}>
              <small>
                {escapeControl(m.feed)}
                {m.line != null ? ` · line ${fmt(m.line)}` : ""} ({escapeControl(m.role)})
              </small>
              <code className="rule">{escapeControl(m.text)}</code>
            </div>
          ))}
        </details>
      ) : (
        attr.state === "complete" && <p>No attributed rules matched.</p>
      )}
    </>
  );
}

function QueryContextSection({
  detail,
  edges,
  bundles,
  go,
}: Readonly<{
  detail: LogDetail;
  edges: readonly { id?: string; name?: string }[] | undefined;
  bundles: readonly { id?: string; name?: string }[] | undefined;
  go: Go;
}>) {
  const { context } = detail;
  const edge = edges?.find((e) => e.id === detail.edge);
  const policyBundles = Object.entries(context.policy.bundles);
  const rows = buildQueryContextFacts(detail, edge);

  const reason = asReason(detail.reason);
  const decidingBundleId = reason?.bundle;
  const decidingBundle = decidingBundleId ? context.policy.bundles[decidingBundleId] : undefined;
  const explainName =
    reason?.stage && reason.stage !== "query" && reason.value ? reason.value : detail.qname;
  const attr = detail.attribution ?? null;

  return (
    <>
      <Section title="Context and assignment at query time">
        <FactList rows={rows} />
        {context.since.profile_changed && (
          <Note severity="warning" title="Profile changed since this query">
            <p>The profile configuration changed after this query was recorded.</p>
          </Note>
        )}
        {context.since.bundle_changed.length > 0 && (
          <Note severity="warning" title="Bundles changed since this query">
            <p>
              Changed bundles: {context.since.bundle_changed.map((b) => escapeControl(b)).join(", ")}.
            </p>
          </Note>
        )}
        {!context.since.complete && (
          <p>Configuration change history no longer reaches back to this query's timestamp.</p>
        )}
        {policyBundles.length > 0 && (
          <details>
            <summary>Recorded bundle versions ({fmt(policyBundles.length)})</summary>
            <FactList
              rows={policyBundles.map(([bid, info]) => {
                const name = bundles?.find((b) => b.id === bid)?.name;
                let versionLabel: string;
                if (info.head) {
                  const activating = info.partial ? " (activating)" : "";
                  versionLabel = `${escapeControl(info.head.slice(0, 16))}${activating}`;
                } else {
                  versionLabel = `${escapeControl(info.recorded)} (not retained)`;
                }
                return {
                  label:
                    name && name !== bid
                      ? `${escapeControl(name)} (${escapeControl(bid)})`
                      : escapeControl(bid),
                  value: versionLabel,
                };
              })}
            />
          </details>
        )}
        {attr && <QueryAttributionBlock attr={attr} />}
        {decidingBundleId && (
          <BundleHeadExplain
            bundleId={decidingBundleId}
            name={explainName}
            recordedHead={decidingBundle?.head ?? decidingBundle?.recorded}
            qtype={detail.qtype}
            clientMac={detail.device}
            sourceAddr={detail.source_addr}
            tags={detail.ctag}
          />
        )}
      </Section>

      <Section title="Related resources">
        {edge?.id && (
          <LinkRow
            go={go}
            page="unifi"
            id={edge.id}
            label={escapeControl(edge.name || edge.id)}
            meta="Gateway"
            icon={<Router size={16} />}
          />
        )}
        {decidingBundleId && bundles?.some((b) => b.id === decidingBundleId) && (
          <LinkRow
            go={go}
            page="bundles"
            id={decidingBundleId}
            label={escapeControl(bundles.find((b) => b.id === decidingBundleId)?.name || decidingBundleId)}
            meta="Bundle"
            icon={<Layers size={16} />}
          />
        )}
      </Section>
    </>
  );
}

function formatTrialMatchRole(role: string, by: string | null | undefined): string | null {
  if (role && by) return `${escapeControl(role)} (by ${escapeControl(by)})`;
  if (role) return escapeControl(role);
  if (by) return `by ${escapeControl(by)}`;
  return null;
}

function TrialBundleMatchesSection({
  wouldBlocks,
  bundles,
  feeds,
  flagged,
  go,
}: Readonly<{
  wouldBlocks: LogDetail["would_blocks"];
  bundles: readonly { id?: string; name?: string }[] | undefined;
  feeds: readonly { id?: string; name?: string }[] | undefined;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const feedNames = useMemo(
    () => new Map((feeds ?? []).map((f) => [f.id ?? "", f.name || f.id || ""])),
    [feeds],
  );
  if (wouldBlocks.length === 0) return null;

  return (
    <Section title="Trial bundle matches">
      <p>
        Historical trial evidence recorded at query time. These matches did not block the reply and may differ from
        current rules.
      </p>
      {wouldBlocks.map((wb, wbIdx) => {
        const existingBundle = bundles?.find((b) => b.id === wb.bundle);
        const bundleLabel = escapeControl(existingBundle?.name || wb.bundle);
        const contextRows: FactRow[] = [];
        if (wb.stage) contextRows.push({ label: "Stage", value: escapeControl(wb.stage) });
        if (wb.key) contextRows.push({ label: "Matched key", value: displayText(wb.key, flagged) });
        if (wb.status) contextRows.push({ label: "Check status", value: escapeControl(wb.status) });
        if (wb.head) {
          contextRows.push({ label: "Recorded head", value: <code>{escapeControl(wb.head.slice(0, 12))}</code> });
        }

        return (
          <div key={`${wb.bundle}:${wb.head}:${wbIdx}`} className="live-card">
            {existingBundle ? (
              <LinkRow
                go={go}
                page="bundles"
                id={wb.bundle}
                label={bundleLabel}
                meta="Bundle"
                icon={<Layers size={16} />}
              />
            ) : (
              <p>
                <strong>{bundleLabel}</strong>
                {bundles !== undefined && " · Historical bundle (no longer exists)"}
              </p>
            )}
            {contextRows.length > 0 && <FactList rows={contextRows} />}
            {wb.matches.length > 0 ? (
              <details open>
                <summary>Matched trial rules ({fmt(wb.matches.length)})</summary>
                {wb.matches.map((m, idx) => {
                  const feedName = escapeControl(feedNames.get(m.feed) || m.feed);
                  const meta = [
                    feedName,
                    m.line != null ? `line ${fmt(m.line)}` : null,
                    formatTrialMatchRole(m.role, m.by),
                    m.stage ? escapeControl(m.stage) : null,
                    m.rule_type ? escapeControl(m.rule_type) : null,
                    m.value ? displayText(m.value, flagged) : null,
                  ]
                    .filter(Boolean)
                    .join(" · ");
                  return (
                    <div key={`${m.feed}:${m.entry ?? "none"}:${m.line ?? "none"}:${idx}`}>
                      <small>{meta}</small>
                      <code className="rule">{escapeControl(m.text)}</code>
                    </div>
                  );
                })}
              </details>
            ) : (
              <p>
                Detailed matched rules are unavailable for this historical trial check
                {wb.status ? ` (${escapeControl(wb.status)})` : ""}. Current rules may differ.
              </p>
            )}
          </div>
        );
      })}
    </Section>
  );
}

function QueryChecksSection({
  detail,
  bundles,
  feeds,
  providerNames,
  knownProviders,
  flagged,
  go,
}: Readonly<{
  detail: LogDetail;
  bundles: readonly { id?: string; name?: string }[] | undefined;
  feeds: readonly { id?: string; name?: string }[] | undefined;
  providerNames: ReadonlyMap<string, string>;
  knownProviders: ReadonlySet<string>;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const checkRows: FactRow[] = [];
  if (detail.wire_check) checkRows.push({ label: "Wire check", value: escapeControl(detail.wire_check) });
  if (detail.cold_check) checkRows.push({ label: "Cold lookup check", value: escapeControl(detail.cold_check) });
  if (detail.cold_unchecked.length > 0) {
    checkRows.push({
      label: "Unchecked cold bundles",
      value: detail.cold_unchecked.map((b) => escapeControl(b)).join(", "),
    });
  }
  if (detail.answer_missing) checkRows.push({ label: "Upstream answer", value: "Missing (preview only)" });
  if (detail.truncated) checkRows.push({ label: "Record payload", value: "Truncated" });

  return (
    <>
      {checkRows.length > 0 && (
        <Section title="Checks and integrity">
          <FactList rows={checkRows} />
        </Section>
      )}
      <TrialBundleMatchesSection
        wouldBlocks={detail.would_blocks}
        bundles={bundles}
        feeds={feeds}
        flagged={flagged}
        go={go}
      />
      {detail.lookups.length > 0 && (
        <Section title="Lookup providers">
          {detail.lookups.map((l, i) => {
            const label = escapeControl(providerNames.get(l.provider) ?? l.provider);
            const parts = [
              l.timed_out ? "timed out" : null,
              l.verdict ? escapeControl(l.verdict) : null,
              l.source === "cache" ? "cached" : null,
              l.retry ? "retry" : null,
              l.ms != null ? `${l.ms} ms` : null,
              l.score != null ? `score ${l.score}` : null,
              l.reason ? displayText(l.reason, flagged) : null,
            ].filter(Boolean);
            return (
              <div key={`${l.provider}:${i}`}>
                {knownProviders.has(l.provider) ? (
                  <LinkRow
                    go={go}
                    page="lookups"
                    id={l.provider}
                    label={label}
                    meta={parts.join(" · ")}
                    icon={<Radar size={16} />}
                  />
                ) : (
                  <p>
                    <strong>{label}</strong> · {parts.join(" · ")}
                  </p>
                )}
                {l.detail && <code className="rule">{displayText(displayValue(l.detail), flagged)}</code>}
              </div>
            );
          })}
        </Section>
      )}
    </>
  );
}

function ExpiredQueryNotice({
  recordId,
  coverage,
  go,
}: Readonly<{
  recordId: string;
  coverage: Coverage | undefined;
  go: Go;
}>) {
  const retained = coverage?.query_logs.retained_from;
  return (
    <div className="tab-body">
      <Note severity="warning" title="Query record expired or not found">
        <p>
          Core no longer has query record <code>{escapeControl(recordId)}</code>. It may have aged out of the query
          log retention window.
        </p>
        {retained && <p>Retained query logs currently start at {timestamp(retained)}.</p>}
        <div className="live-banner-actions">
          <a className="action secondary" {...go.link("queries")}>
            Back to Queries
          </a>
        </div>
      </Note>
    </div>
  );
}

function widenRouteBounds(
  routeFrom: string | undefined,
  routeTo: string | undefined,
  tsMs: number,
): { from?: string; to?: string } {
  let from = routeFrom;
  let to = routeTo;
  if (Number.isFinite(tsMs)) {
    const fromMs = from ? Date.parse(from) : Number.NaN;
    const toMs = to ? Date.parse(to) : Number.NaN;
    if (Number.isFinite(fromMs) && tsMs < fromMs) from = new Date(tsMs - 60_000).toISOString();
    if (Number.isFinite(toMs) && tsMs >= toMs) to = new Date(tsMs + 60_000).toISOString();
  }
  return { ...(from ? { from } : {}), ...(to ? { to } : {}) };
}

function historicalWindowFor(tsMs: number, coverage: Coverage | undefined): { from: string; to: string } {
  let fromMs = tsMs - 3_600_000;
  const retainedStr = coverage?.query_logs.retained_from;
  const retainedMs = retainedStr ? Date.parse(retainedStr) : Number.NaN;
  if (Number.isFinite(retainedMs) && fromMs < retainedMs) fromMs = retainedMs;
  const toMs = Math.max(fromMs + 60_000, tsMs + 3_600_000);
  return { from: new Date(fromMs).toISOString(), to: new Date(toMs).toISOString() };
}

function sameNameFiltersFor(
  detail: LogDetail,
  routeFilters: LiveFilters | undefined,
  coverage: Coverage | undefined,
): LiveFilters {
  const filters: LiveFilters = { qname: detail.qname, match: "exact" };
  if (routeFilters?.edge) filters.edge = routeFilters.edge;
  const tsMs = Date.parse(detail.ts);
  if (routeFilters?.from || routeFilters?.to) {
    return { ...filters, ...widenRouteBounds(routeFilters.from, routeFilters.to, tsMs) };
  }
  if (Number.isFinite(tsMs) && Date.now() - tsMs > 23 * 3_600_000) {
    return { ...filters, ...historicalWindowFor(tsMs, coverage) };
  }
  return filters;
}

function queryPermanentAction(decision: string): "allow" | "block" | null {
  if (decision === "block") return "allow";
  if (decision === "allow" || decision === "rewrite") return "block";
  return null;
}

function QueryQuickActions({
  detail,
  edges,
  flagged,
  onExistingGrant,
}: Readonly<{
  detail: LogDetail;
  edges: readonly EdgeView[] | undefined;
  flagged: ReadonlySet<string>;
  onExistingGrant: (feedback: ExistingGrantFeedback | null) => void;
}>) {
  const action = queryPermanentAction(detail.decision);
  const showTemporary = detail.decision === "block";
  const showPermanent = Boolean(action && detail.qname);
  if (!showTemporary && !showPermanent) return null;
  return (
    <QuickActions>
      {showTemporary && (
        <LiveTemporaryAllow
          detail={detail}
          edges={edges}
          flagged={flagged}
          onExistingGrant={onExistingGrant}
        />
      )}
      {showPermanent && action && (
        <LivePermanentRule
          key={detail.id}
          action={action}
          name={detail.qname}
          log={{
            profile: detail.profile,
            reason: detail.reason,
            decision: detail.decision,
            qtype: detail.qtype,
            source_addr: detail.source_addr,
            device: detail.device,
            ctag: detail.ctag,
          }}
        />
      )}
    </QuickActions>
  );
}

function QueryOverviewContent({
  detail,
  routeFilters,
  coverage,
  edges,
  bundles,
  feeds,
  providerNames,
  knownProviders,
  flagged,
  go,
}: Readonly<{
  detail: LogDetail;
  routeFilters?: LiveFilters;
  coverage: Coverage | undefined;
  edges: readonly EdgeView[] | undefined;
  bundles: readonly { id?: string; name?: string }[] | undefined;
  feeds: readonly { id?: string; name?: string }[] | undefined;
  providerNames: ReadonlyMap<string, string>;
  knownProviders: ReadonlySet<string>;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const [existingGrantFeedback, setExistingGrantFeedback] = useState<ExistingGrantFeedback | null>(null);
  const reason = reasonWords(detail.decision, detail.reason, detail.profile);
  const displayQname = displayText(detail.qname, flagged);
  const replyNote = [
    detail.response.incomplete ? "Only a preview was retained for this reply." : null,
    detail.response.approximate ? "Reply reconstructed under current serving rules (approximate)." : null,
  ]
    .filter(Boolean)
    .join(" ");
  const sameNameFilters = sameNameFiltersFor(detail, routeFilters, coverage);

  return (
    <>
      <Identity icon={<Globe size={22} />} title={displayQname}>
        <State tone={decisionToneFor(detail.decision)}>
          {names[detail.decision] ?? escapeControl(detail.decision)}
        </State>{" "}
        · {escapeControl(detail.qtype)} · {escapeControl(detail.rcode)} · {relativeTime(detail.ts)}
      </Identity>

      <Section
        title="Recorded decision"
        action={
          <a
            className="text-link"
            {...go.link("queries", undefined, undefined, undefined, undefined, sameNameFilters)}
          >
            Same name <ArrowUpRight size={14} />
          </a>
        }
      >
        <p>{displayText(reason.sentence, flagged)}</p>
        <FactList
          rows={[
            { label: "Timestamp", value: timestamp(detail.ts) },
            { label: "Decision", value: names[detail.decision] ?? escapeControl(detail.decision) },
            { label: "Reason", value: displayText(reason.short, flagged) },
            ...(detail.cname.length > 0
              ? [{ label: "CNAME chain", value: detail.cname.map((c) => displayText(c, flagged)).join(" → ") }]
              : []),
          ]}
        />
      </Section>

      <QueryContextSection detail={detail} edges={edges} bundles={bundles} go={go} />

      <DecodedMessageSection
        title="Client reply"
        message={detail.response.decoded}
        records={detail.response.records}
        flagged={flagged}
        note={replyNote || undefined}
      />

      {detail.answer && (
        <DecodedMessageSection
          title="Upstream answer"
          message={detail.answer.decoded}
          records={detail.answer.records}
          flagged={flagged}
        />
      )}

      <QueryChecksSection
        detail={detail}
        bundles={bundles}
        feeds={feeds}
        providerNames={providerNames}
        knownProviders={knownProviders}
        flagged={flagged}
        go={go}
      />

      <DnssecQuerySection answerId={detail.answer_id} flagged={flagged} />

      <QueryGrantsSection
        detail={detail}
        edges={edges}
        flagged={flagged}
        go={go}
        existingFeedback={existingGrantFeedback}
        onDismissExistingFeedback={() => setExistingGrantFeedback(null)}
      />

      <QueryQuickActions
        detail={detail}
        edges={edges}
        flagged={flagged}
        onExistingGrant={setExistingGrantFeedback}
      />
    </>
  );
}

export function LiveQueryInspector({
  recordId,
  tab,
  setTab,
  routeFilters,
  go,
  dismiss,
}: Readonly<{
  recordId: string;
  tab: string;
  setTab: SelectTab;
  routeFilters?: LiveFilters;
  go: Go;
  dismiss: () => void;
}>) {
  const detailQuery = useQuery({
    queryKey: qk.logRecord(recordId),
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/logs/{id}", { params: { path: { id: recordId } }, signal })),
    retry: false,
    refetchInterval: (query) => {
      const spans = query.state.data?.async_waterfall?.spans;
      return spans?.some((s) => s.outcome === "pending") ? 2_000 : false;
    },
  });
  const coverageQuery = useQuery({
    queryKey: qk.coverage,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/coverage", { signal })),
  });
  const edgesQuery = useEdges();
  const bundlesQuery = useEntities("bundles");
  const feedsQuery = useEntities("feeds");
  const lookupsQuery = useEntities("lookup-providers");
  const openAlertsQuery = useOpenAlerts();

  const flagged = useMemo(() => flaggedDomainsOf(openAlertsQuery.data), [openAlertsQuery.data]);
  const providerNames = useMemo(
    () => new Map((lookupsQuery.data ?? []).map((p) => [p.id ?? "", p.name || p.id || ""])),
    [lookupsQuery.data],
  );
  const knownProviders = useMemo(
    () => new Set((lookupsQuery.data ?? []).map((p) => p.id ?? "").filter(Boolean)),
    [lookupsQuery.data],
  );

  const notFound = detailQuery.error instanceof ApiError && detailQuery.error.status === 404;

  function renderBody() {
    if (detailQuery.isPending) {
      return (
        <div className="tab-body">
          <p>Loading query record…</p>
        </div>
      );
    }
    if (notFound) {
      return <ExpiredQueryNotice recordId={recordId} coverage={coverageQuery.data} go={go} />;
    }
    if (!detailQuery.data) {
      return (
        <div className="tab-body">
          <Note severity="critical" title="Could not load query record">
            <p>{errorMessage(detailQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void detailQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      );
    }

    const detail = detailQuery.data;
    const overview = (
      <QueryOverviewContent
        detail={detail}
        routeFilters={routeFilters}
        coverage={coverageQuery.data}
        edges={edgesQuery.data}
        bundles={bundlesQuery.data}
        feeds={feedsQuery.data}
        providerNames={providerNames}
        knownProviders={knownProviders}
        flagged={flagged}
        go={go}
      />
    );
    const timeline = <LiveQueryTimeline detail={detail} providerNames={providerNames} />;

    return (
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          { label: "Overview", content: overview },
          { label: "Timeline", content: timeline },
        ]}
      />
    );
  }

  return (
    <>
      <div className="panel-head">
        <strong>Query details</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">{renderBody()}</div>
    </>
  );
}
