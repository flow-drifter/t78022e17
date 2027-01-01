import { useMemo, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Download,
  Globe,
  Layers,
  Radar,
  SearchCheck,
  EyeOff,
} from "lucide-react";
import { ApiError } from "@/api/errors";
import { client, saveBlob, unwrap } from "@/api/http";
import { useAllAlerts, useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import { useKnownDevices, useUnifiClients } from "@/api/queries/unifi";
import type { ExplainValueType } from "@/api/schema";
import type {
  BundleDef,
  Coverage,
  EdgeView,
  Explanation,
  FeedDef,
  KnownDevice,
  LogDetail,
  ProfileDef,
  UnifiClientView,
} from "@/api/types";
import { PARTIAL_EXPLANATION, REWRITE_ORDER_UNKNOWN } from "@/features/check/preview";
import { asReason, blockedByUpstream, failedUpstream, reasonWords, uncheckedWords, upstreamBlockText, upstreamFailureText } from "@/features/queries/reason";
import { comparisonCause, comparisonOutcome } from "@/features/queries/comparison";
import { resolverRaces, rowOutcome, words, type Span } from "@/features/queries/waterfall-outcomes";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { matchRoleLabel } from "@/lib/terms";
import { displayValue, escapeControl } from "@/lib/text";
import { assignmentReason } from "@/features/unifi/reasons";
import { DeviceArt } from "../../console/art";
import {
  ActionHint,
  FactList,
  type FactRow,
  HeaderLink,
  Identity,
  LinkRow,
  Note,
  Panels,
  QuickActions,
  Section,
  UnavailableAction,
} from "../../console/primitives";
import { fmt, type Go, type LiveFilters, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { nameIn } from "./entity-name";
import { InspectorShell } from "./inspector-shell";
import { DecodedMessageSection } from "./dns-message";
import { deviceContextLine, protocolLabel } from "./helpers";
import { QueryResult, queryResult } from "./query-result";
import { LiveIgnoreRule } from "./ignore-rule";
import { LivePermanentRule } from "./permanent-rule";
import { stageValueType } from "./profile-check";
import { useCurrentProfileCheck, type QueryCheckCatalog } from "./query-inspector-checks";
import {
  DnssecQuerySection,
  QueryOutcomesSection,
  QueryRelatedResourcesSection,
  useQueryDnssecEvidence,
  verifyAssociatedAlerts,
} from "./query-inspector-evidence";
import { Loading, loadingPanels } from "./loading";
import { ReadErrorNote } from "./read-note";
import { LiveTemporaryAllow, QueryGrantsSection, type ExistingGrantFeedback } from "./temporary-allow";
import { ProfileName } from "./profile-label";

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

function formatUs(us: number): string {
  if (us < 1000) return `${Math.round(us)} µs`;
  return `${(us / 1000).toLocaleString("en-US", { maximumFractionDigits: 2 })} ms`;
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

function renderInspectorProviderLink(
  providerId: string,
  providerNames: ReadonlyMap<string, string>,
  knownProviders: ReadonlySet<string>,
  providersLoaded: boolean,
  go: Go,
) {
  const label = escapeControl(providerNames.get(providerId) ?? providerId);
  if (knownProviders.has(providerId)) {
    return (
      <a className="text-link" {...go.link("lookups", providerId)}>
        {label}
      </a>
    );
  }
  if (providersLoaded) {
    return (
      <span>
        {label} <small>(deleted provider)</small>
      </span>
    );
  }
  return <span>{label}</span>;
}

function formatAsyncQueueNote(queuedUs: number | null | undefined, startUs: number): string {
  if (queuedUs == null) return "";
  if (queuedUs < startUs) return `Queued ${formatUs(startUs - queuedUs)} · `;
  if (startUs < queuedUs) {
    return `Joined in-flight (started ${formatOffsetUs(startUs)}, joined ${formatOffsetUs(queuedUs)}) · `;
  }
  return "";
}

type AsyncSpan = NonNullable<LogDetail["async_waterfall"]>["spans"][number];

function formatPartialAsyncOffsets(span: AsyncSpan): string {
  const parts: string[] = [];
  if (span.queued_us != null) parts.push(`Queued ${formatOffsetUs(span.queued_us)}`);
  if (span.end_us != null) parts.push(`Finished ${formatOffsetUs(span.end_us)}`);
  return parts.join(" · ");
}

function AsyncLookupRow({
  span,
  label,
  providerLink,
  origin,
  scale,
}: Readonly<{
  span: AsyncSpan;
  label: string;
  providerLink: ReactNode;
  origin: number;
  scale: number;
}>) {
  const meta = [
    words(span.outcome),
    span.shared ? "shared" : null,
    span.prior_failures > 0 ? `${fmt(span.prior_failures)} prior failures` : null,
  ]
    .filter(Boolean)
    .join(" · ");

  if (span.start_us == null || span.end_us == null) {
    const offsets = formatPartialAsyncOffsets(span);
    return (
      <div className="timing-group">
        <p>
          <strong>{providerLink}</strong> · {meta}
        </p>
        {offsets && <small>{offsets}</small>}
      </div>
    );
  }

  const queueNote = formatAsyncQueueNote(span.queued_us, span.start_us);
  const wait = span.queued_us != null && span.queued_us < span.start_us ? span.queued_us : undefined;
  return (
    <div className="timing-group">
      <TimingRow
        title={label}
        outcome={meta}
        start={span.start_us}
        end={span.end_us}
        wait={wait}
        origin={origin}
        scale={scale}
        tone="async"
      />
      <small>
        {providerLink} · {queueNote}Finished {formatOffsetUs(span.end_us)}
      </small>
    </div>
  );
}

const WATERFALL_GROUPS: readonly [string, readonly string[]][] = [
  ["Request handling", ["admission", "query_filter", "answer_cache"]],
  ["Upstream DNS", ["resolution", "upstream_attempt"]],
  ["Inline lookup providers", ["provider"]],
  ["Reply to client", ["response_checks", "firewall", "reply"]],
];

function spanOutcomeText(s: Span, race: ReturnType<typeof resolverRaces> extends Map<number, infer V> ? V | undefined : never): string {
  const source =
    (s.operation === "resolution" || s.operation === "answer_cache") && s.source ? escapeControl(s.source) : null;
  return [source, rowOutcome(s, race)].filter(Boolean).join(" · ");
}

function RequestWaterfallSection({
  detail,
  trace,
  total,
  races,
  providerNames,
  knownProviders,
  providersLoaded,
  go,
}: Readonly<{
  detail: LogDetail;
  trace: LogDetail["trace"] | null;
  total: number;
  races: ReturnType<typeof resolverRaces>;
  providerNames: ReadonlyMap<string, string>;
  knownProviders: ReadonlySet<string>;
  providersLoaded: boolean;
  go: Go;
}>) {
  const knownOps = new Set<string>(WATERFALL_GROUPS.flatMap(([, ops]) => [...ops]));
  const result = queryResult(detail);
  const otherSpans = trace ? trace.spans.filter((s) => !knownOps.has(s.operation)) : [];

  return (
    <section className="section" aria-label="Request waterfall">
      <div className="section-title">
        <h3>Request timing</h3>
      </div>
      <fieldset
        className={"timing-total " + result.tone}
        aria-label={result.label}
      >
        <span>Request duration</span>
        <strong>{formatUs(total)}</strong>
      </fieldset>
      {!trace ? (
        <p>
          No edge request trace was captured for this query. Background lookup timings cannot be linked when edge
          request tracing is disabled or has expired.
        </p>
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
          {WATERFALL_GROUPS.map(([heading, ops]) => {
            const rows = trace.spans.filter((s) => ops.includes(s.operation));
            const send = heading === "Reply to client" ? trace.delivery : null;
            const delivery = send ? deliveryPresentation(send.outcome) : null;
            if (rows.length === 0 && !send) return null;
            return (
              <div key={heading} className="timing-group">
                <h4>{heading}</h4>
                {rows.map((s) => (
                  <div key={s.id}>
                    <TimingRow
                      title={spanTitle(s, providerNames)}
                      outcome={spanOutcomeText(s, races.get(s.id))}
                      start={s.start_us}
                      end={s.start_us + s.duration_us}
                      scale={total}
                      tone={spanTone(s)}
                    />
                    {s.operation === "provider" && s.source && (
                      <small>
                        Provider:{" "}
                        {renderInspectorProviderLink(s.source, providerNames, knownProviders, providersLoaded, go)}
                      </small>
                    )}
                  </div>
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
  );
}

function BackgroundLookupsSection({
  hasTrace,
  asyncWf,
  providerNames,
  knownProviders,
  providersLoaded,
  go,
}: Readonly<{
  hasTrace: boolean;
  asyncWf: LogDetail["async_waterfall"] | null;
  providerNames: ReadonlyMap<string, string>;
  knownProviders: ReadonlySet<string>;
  providersLoaded: boolean;
  go: Go;
}>) {
  const asyncSpans = asyncWf?.spans ?? [];
  const asyncOffsets = asyncSpans.flatMap((s) =>
    [s.queued_us, s.start_us, s.end_us].filter((v): v is number => v != null),
  );
  const asyncOrigin = Math.min(0, ...asyncOffsets);
  const asyncScale = Math.max(1, ...asyncOffsets.map((v) => v - asyncOrigin));

  return (
    <Section title="Background lookups" action={<small>Core · Async</small>}>
      {asyncSpans.length === 0 && !asyncWf?.truncated ? (
        <p>
          {hasTrace
            ? "Request trace retained; no background lookups were recorded for this query (or background trace links have expired)."
            : "Background lookup timings are unavailable because no edge request trace was captured for this query."}
        </p>
      ) : (
        <>
          {asyncWf?.truncated && (
            <Note severity="warning" title="Background trace truncated">
              <p>Core truncated the asynchronous lookup waterfall for this query.</p>
            </Note>
          )}
          {asyncSpans.map((s, idx) => (
            <AsyncLookupRow
              key={`${s.provider}:${idx}`}
              span={s}
              label={escapeControl(providerNames.get(s.provider) ?? s.provider)}
              providerLink={renderInspectorProviderLink(
                s.provider,
                providerNames,
                knownProviders,
                providersLoaded,
                go,
              )}
              origin={asyncOrigin}
              scale={asyncScale}
            />
          ))}
        </>
      )}
    </Section>
  );
}

function LiveQueryTimeline({
  detail,
  providerNames,
  knownProviders,
  providersLoaded,
  go,
}: Readonly<{
  detail: LogDetail;
  providerNames: ReadonlyMap<string, string>;
  knownProviders: ReadonlySet<string>;
  providersLoaded: boolean;
  go: Go;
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

  return (
    <div className="waterfall">
      <RequestWaterfallSection
        detail={detail}
        trace={trace}
        total={total}
        races={races}
        providerNames={providerNames}
        knownProviders={knownProviders}
        providersLoaded={providersLoaded}
        go={go}
      />
      <BackgroundLookupsSection
        hasTrace={Boolean(trace)}
        asyncWf={asyncWf}
        providerNames={providerNames}
        knownProviders={knownProviders}
        providersLoaded={providersLoaded}
        go={go}
      />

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

function BundleHeadExplain({
  bundleId,
  name,
  valueType,
  recordedHead,
  qtype,
  clientMac,
  sourceAddr,
  tags,
}: Readonly<{
  bundleId: string;
  name: string;
  valueType: ExplainValueType;
  recordedHead: string | null | undefined;
  qtype: string;
  clientMac: string | null | undefined;
  sourceAddr: string;
  tags: string | null | undefined;
}>) {
  const bundles = useEntities("bundles").data;
  const [mode, setMode] = useState<"idle" | "recorded" | "current">("idle");
  const headParam = mode === "recorded" ? (recordedHead ?? undefined) : undefined;

  const explainQuery = useQuery({
    queryKey: [
      "bundle-explain",
      bundleId,
      name,
      valueType,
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
              value_type: valueType,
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
          <SearchCheck size={15} /> Check this bundle again
        </button>
      </div>
      {mode !== "idle" && explainQuery.isPending && <Loading>Checking bundle {escapeControl(nameIn(bundles, bundleId))}…</Loading>}
      {mode !== "idle" && gone && (
        <Note severity="warning" title="Historical bundle version no longer retained">
          <p>
            Core no longer keeps bundle version {escapeControl((recordedHead ?? "").slice(0, 16))}. You can still
            check it as it is now.
          </p>
        </Note>
      )}
      {mode !== "idle" && explainQuery.error && !gone && (
        <ReadErrorNote
          title="Could not explain bundle"
          error={explainQuery.error}
          inCard
          onRetry={() => void explainQuery.refetch()}
        />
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
  const feeds = useEntities("feeds").data;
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
      {data.partial && <Note severity="warning">{PARTIAL_EXPLANATION}</Note>}
      {data.rewrite_order_unknown && <Note severity="warning">{REWRITE_ORDER_UNKNOWN}</Note>}
      {data.matches.length === 0 && <p>No rules in this bundle matched.</p>}
      {data.matches.map((m, i) => (
        <div key={`${m.feed}:${m.line ?? "none"}:${i}`}>
          <small>
            {escapeControl(nameIn(feeds, m.feed))}
            {m.line != null ? ` · line ${fmt(m.line)}` : ""} ({matchRoleLabel(m.role)})
          </small>
          <code className="rule">{escapeControl(m.rule)}</code>
        </div>
      ))}
    </div>
  );
}

function buildQueryContextFacts(
  detail: LogDetail,
  edge: { id?: string; name?: string } | undefined,
): FactRow[] {
  const { context } = detail;
  const selectionReason = context.profile_selection.reason;
  const selectionLabel = selectionReason
    ? escapeControl(assignmentReason(selectionReason))
    : "None recorded";
  const rows: FactRow[] = [
    { label: "Gateway", value: escapeControl(edge?.name || detail.edge) },
    { label: "Listener", value: escapeControl(context.profile_selection.listener || detail.listener) },
    { label: "Protocol", value: protocolLabel(detail.proto) },
    { label: "Profile", value: detail.profile ? <ProfileName id={detail.profile} /> : "None" },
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
      value: (
        <span className="context-device">
          <DeviceArt device={{ name: detail.device_context.name ?? "" }} thumbnail={detail.device_context.icon} size={20} />
          {deviceContextLine(detail.device_context)}
        </span>
      ),
    });
  }
  const edgeCfg = context.policy.edge_config ?? context.policy.edge_config_recorded;
  if (edgeCfg) rows.push({ label: "Edge configuration", value: escapeControl(edgeCfg.slice(0, 16)) });
  return rows;
}

function QueryAttributionBlock({ attr }: Readonly<{ attr: NonNullable<LogDetail["attribution"]> }>) {
  const feeds = useEntities("feeds").data;
  const bundles = useEntities("bundles").data;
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
              <strong>{escapeControl(nameIn(bundles, u.bundle))}</strong> ({escapeControl(u.head.slice(0, 16))}) ·{" "}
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
                {escapeControl(nameIn(feeds, m.feed))}
                {m.line != null ? ` · line ${fmt(m.line)}` : ""} ({matchRoleLabel(m.role, m.by)})
              </small>
              <code className="rule">{escapeControl(m.text)}</code>
            </div>
          ))}
        </details>
      ) : (
        attr.state === "complete" && <p>No attributed rules matched.</p>
      )}
      {attr.comparisons.length > 0 && (
        <details open>
          <summary>Compared with the feed's own exceptions ({fmt(attr.comparisons.length)})</summary>
          {attr.comparisons.map((c, i) => (
            <div key={`${c.cause}:${c.exception.entry}:${i}`}>
              <small>
                {escapeControl(nameIn(feeds, c.feed))}
                {c.exception.line != null ? ` · line ${fmt(c.exception.line)}` : ""} · {comparisonCause(c)}
              </small>
              <code className="rule">{escapeControl(c.exception.text)}</code>
              <p>{escapeControl(comparisonOutcome(c))}</p>
            </div>
          ))}
        </details>
      )}
    </>
  );
}

function QueryContextSection({
  detail,
  edges,
  bundles,
}: Readonly<{
  detail: LogDetail;
  edges: readonly { id?: string; name?: string }[] | undefined;
  bundles: readonly { id?: string; name?: string }[] | undefined;
}>) {
  const { context } = detail;
  const edge = edges?.find((e) => e.id === detail.edge);
  const policyBundles = Object.entries(context.policy.bundles);
  const rows = buildQueryContextFacts(detail, edge);

  const reason = asReason(detail.reason);
  const decidingBundleId = reason?.bundle;
  const decidingBundle = decidingBundleId ? context.policy.bundles[decidingBundleId] : undefined;
  const responseHop = reason?.stage && reason.stage !== "query" && reason.value ? reason.value : null;
  const explainName = responseHop ?? detail.qname;
  // Edge checks each CNAME hop as a CNAME lookup; answer addresses and SVCB/HTTPS targets and
  // hints keep the question's own type, so ask the bundle about the type edge actually checked.
  const explainQtype = responseHop !== null && reason?.stage === "cname" ? "CNAME" : detail.qtype;
  const attr = detail.attribution ?? null;

  return (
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
            Changed bundles: {context.since.bundle_changed.map((b) => escapeControl(nameIn(bundles, b))).join(", ")}.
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
          valueType={responseHop === null ? "name" : stageValueType(reason.stage)}
          recordedHead={decidingBundle?.head ?? decidingBundle?.recorded}
          qtype={explainQtype}
          clientMac={detail.device}
          sourceAddr={detail.source_addr}
          tags={detail.ctag}
        />
      )}
    </Section>

  );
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
                    matchRoleLabel(m.role, m.by),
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
  providersLoaded,
  flagged,
  go,
}: Readonly<{
  detail: LogDetail;
  bundles: readonly { id?: string; name?: string }[] | undefined;
  feeds: readonly { id?: string; name?: string }[] | undefined;
  providerNames: ReadonlyMap<string, string>;
  knownProviders: ReadonlySet<string>;
  providersLoaded: boolean;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const checkRows: FactRow[] = [];
  if (detail.wire_check) checkRows.push({ label: "Wire check", value: escapeControl(detail.wire_check) });
  if (detail.cold_check) checkRows.push({ label: "Cold lookup check", value: escapeControl(detail.cold_check) });
  if (detail.cold_unchecked.length > 0) {
    checkRows.push({
      label: "Unchecked cold bundles",
      value: detail.cold_unchecked.map((b) => escapeControl(nameIn(bundles, b))).join(", "),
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
        <Section title="Inline lookup providers">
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
                    <strong>{label}</strong>
                    {providersLoaded && <small> (deleted provider)</small>} · {parts.join(" · ")}
                  </p>
                )}
                {l.detail && <code className="rule">{displayText(displayValue(l.detail), flagged)}</code>}
              </div>
            );
          })}
        </Section>
      )}
      {(detail.async_waterfall?.spans.length ?? 0) > 0 && (
        <Section title="Background lookups (after answer)">
          {(detail.async_waterfall?.spans ?? []).map((s, i) => {
            const label = escapeControl(providerNames.get(s.provider) ?? s.provider);
            const dur =
              typeof s.start_us === "number" && typeof s.end_us === "number" && s.end_us >= s.start_us
                ? formatUs(s.end_us - s.start_us)
                : null;
            const parts = [
              words(s.outcome),
              s.shared ? "shared" : null,
              s.prior_failures > 0 ? `${fmt(s.prior_failures)} prior failures` : null,
              dur,
            ].filter(Boolean);
            return (
              <div key={`${s.provider}:${i}`}>
                {knownProviders.has(s.provider) ? (
                  <LinkRow
                    go={go}
                    page="lookups"
                    id={s.provider}
                    label={label}
                    meta={parts.join(" · ")}
                    icon={<Radar size={16} />}
                  />
                ) : (
                  <p>
                    <strong>{label}</strong>
                    {providersLoaded && <small> (deleted provider)</small>} · {parts.join(" · ")}
                  </p>
                )}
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
  check,
  onExistingGrant,
}: Readonly<{
  detail: LogDetail;
  edges: readonly EdgeView[] | undefined;
  flagged: ReadonlySet<string>;
  check: ReactNode;
  onExistingGrant: (feedback: ExistingGrantFeedback | null) => void;
}>) {
  const action = queryPermanentAction(detail.decision);
  const showTemporary = detail.decision === "block";
  const showPermanent = Boolean(action && detail.qname);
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
          flagged={flagged}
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
      <IgnoreDecidingRule detail={detail} />
      {check}
    </QuickActions>
  );
}

/** Ignores the rule that decided a block, which may be written for a parent of the name or for a part of the answer. */
function IgnoreDecidingRule({ detail }: Readonly<{ detail: LogDetail }>) {
  const reason = asReason(detail.reason);
  if (detail.decision !== "block" || !reason?.bundle) return null;
  const decisive = detail.attribution?.matches.find((m) => m.role === "decisive");
  if (!decisive) {
    return (
      <UnavailableAction reason="The rule that decided this query isn't known.">
        <EyeOff />
        Ignore this rule
      </UnavailableAction>
    );
  }
  const blocked = (reason.stage !== "query" && reason.value) || detail.qname;
  return (
    <LiveIgnoreRule
      key={detail.id}
      feed={decisive.feed}
      rule={decisive.text}
      bundle={decisive.bundle}
      name={blocked}
      profile={detail.profile ?? undefined}
      qtype={reason.stage === "query" ? detail.qtype : undefined}
      source_addr={detail.source_addr}
    />
  );
}

function QueryOverviewContent({
  detail,
  routeFilters,
  coverage,
  edges,
  profiles,
  bundles,
  feeds,
  unifiClients,
  unifiClientsPending,
  unifiClientsError,
  knownDevices,
  knownDevicesPending,
  knownDevicesError,
  checkCatalog,
  providerNames,
  knownProviders,
  providersLoaded,
  flagged,
  go,
}: Readonly<{
  detail: LogDetail;
  routeFilters?: LiveFilters;
  coverage: Coverage | undefined;
  edges: readonly EdgeView[] | undefined;
  profiles: readonly ProfileDef[] | undefined;
  bundles: readonly BundleDef[] | undefined;
  feeds: readonly FeedDef[] | undefined;
  unifiClients: readonly UnifiClientView[] | undefined;
  unifiClientsPending: boolean;
  unifiClientsError: unknown;
  knownDevices: readonly KnownDevice[] | undefined;
  knownDevicesPending: boolean;
  knownDevicesError: unknown;
  checkCatalog: QueryCheckCatalog;
  providerNames: ReadonlyMap<string, string>;
  knownProviders: ReadonlySet<string>;
  providersLoaded: boolean;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const [existingGrantFeedback, setExistingGrantFeedback] = useState<ExistingGrantFeedback | null>(null);
  const dnssecEvidence = useQueryDnssecEvidence(detail);
  const alertSearch = useAllAlerts();
  const allAlerts = alertSearch.data?.items;
  const verifiedAlerts = useMemo(
    () =>
      verifyAssociatedAlerts({
        detail,
        alerts: allAlerts,
        exactDnssec: dnssecEvidence.exactResult,
        latestDnssecResults: dnssecEvidence.latestResults,
      }),
    [detail, allAlerts, dnssecEvidence.exactResult, dnssecEvidence.latestResults],
  );
  const nameOf = (kind: "bundle" | "provider" | "profile", id: string) => {
    if (kind === "provider") return providerNames.get(id) ?? id;
    return nameIn(kind === "bundle" ? bundles : profiles, id);
  };
  const reason =
    uncheckedWords(detail.decision, detail.reason, detail.cold_unchecked, nameOf) ??
    reasonWords(detail.decision, detail.reason, detail.profile, detail.lookups, nameOf);
  const check = useCurrentProfileCheck({ detail, catalog: checkCatalog, flagged });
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
        <QueryResult record={detail} />{" "}
        · {escapeControl(detail.qtype)} · {escapeControl(detail.rcode)} · {relativeTime(detail.ts)}
      </Identity>

      <QueryQuickActions
        detail={detail}
        edges={edges}
        flagged={flagged}
        check={check.action}
        onExistingGrant={setExistingGrantFeedback}
      />
      {check.result}

      <Section
        title="Recorded decision"
        action={
          <HeaderLink link={go.link("queries", undefined, undefined, undefined, undefined, sameNameFilters)} label="Same name" />
        }
      >
        {failedUpstream(detail) && !blockedByUpstream(detail) && <p>{displayText(upstreamFailureText(detail.answer?.errors), flagged)}</p>}
        {blockedByUpstream(detail) && <p>{displayText(upstreamBlockText(detail.answer?.errors ?? []), flagged)}</p>}
        <p>{displayText(reason.sentence, flagged)}</p>
        <FactList
          rows={[
            { label: "Timestamp", value: timestamp(detail.ts) },
            { label: "Decision", value: queryResult(detail).label },
            { label: "Reason", value: displayText(reason.short, flagged) },
            ...(detail.cname.length > 0
              ? [{ label: "CNAME chain", value: detail.cname.map((c) => displayText(c, flagged)).join(" → ") }]
              : []),
          ]}
        />
      </Section>

      <QueryOutcomesSection detail={detail} />

      <QueryContextSection
        detail={detail}
        edges={edges}
        bundles={bundles}
      />

      <QueryRelatedResourcesSection
        detail={detail}
        edges={edges}
        profiles={profiles}
        bundles={bundles}
        feeds={feeds}
        unifiClients={unifiClients}
        unifiClientsPending={unifiClientsPending}
        unifiClientsError={unifiClientsError}
        knownDevices={knownDevices}
        knownDevicesPending={knownDevicesPending}
        knownDevicesError={knownDevicesError}
        verifiedAlerts={verifiedAlerts}
        alertSearch={alertSearch}
        dnssec={dnssecEvidence}
        flagged={flagged}
        go={go}
      />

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
        providersLoaded={providersLoaded}
        flagged={flagged}
        go={go}
      />

      <DnssecQuerySection
        detail={detail}
        coverage={coverage}
        evidence={dnssecEvidence}
        verifiedAlerts={verifiedAlerts}
        flagged={flagged}
        go={go}
      />

      <QueryGrantsSection
        detail={detail}
        edges={edges}
        flagged={flagged}
        go={go}
        existingFeedback={existingGrantFeedback}
        onDismissExistingFeedback={() => setExistingGrantFeedback(null)}
      />
    </>
  );
}

function useQueryCheckCatalog() {
  const profilesQuery = useEntities("profiles");
  const zonesQuery = useEntities("forward-zones");
  const groupsQuery = useEntities("upstream-groups");
  const bundlesQuery = useEntities("bundles");
  const feedsQuery = useEntities("feeds");
  const lookupsQuery = useEntities("lookup-providers");

  const { data: profiles, isPending: profilesPending, error: profilesError, refetch: refetchProfiles } = profilesQuery;
  const { data: bundles, isPending: bundlesPending, error: bundlesError, refetch: refetchBundles } = bundlesQuery;
  const { data: feeds, isPending: feedsPending, error: feedsError, refetch: refetchFeeds } = feedsQuery;
  const { data: zones, isPending: zonesPending, error: zonesError, refetch: refetchZones } = zonesQuery;
  const { data: groups } = groupsQuery;
  const { data: providers, isPending: providersPending, error: providersError, refetch: refetchLookups } = lookupsQuery;

  const checkCatalog = useMemo<QueryCheckCatalog>(
    () => ({
      profiles,
      profilesPending,
      profilesError,
      retryProfiles: () => void refetchProfiles(),
      bundles,
      bundlesPending,
      bundlesError,
      feeds,
      feedsPending,
      feedsError,
      zones,
      zonesPending,
      zonesError,
      groups,
      providers,
      providersPending,
      providersError,
      retryPrereqs: () => {
        if (zonesError) void refetchZones();
        if (providersError) void refetchLookups();
        if (bundlesError) void refetchBundles();
        if (feedsError) void refetchFeeds();
      },
    }),
    [
      profiles,
      profilesPending,
      profilesError,
      refetchProfiles,
      bundles,
      bundlesPending,
      bundlesError,
      refetchBundles,
      feeds,
      feedsPending,
      feedsError,
      refetchFeeds,
      zones,
      zonesPending,
      zonesError,
      refetchZones,
      groups,
      providers,
      providersPending,
      providersError,
      refetchLookups,
    ],
  );

  return { profiles, bundles, feeds, providers, checkCatalog };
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
  const { profiles, bundles, feeds, providers, checkCatalog } = useQueryCheckCatalog();
  const openAlertsQuery = useOpenAlerts();
  const detailEdge = detailQuery.data?.edge;
  const unifiClientsQuery = useUnifiClients(detailEdge, { enabled: Boolean(detailEdge) });
  const knownDevicesQuery = useKnownDevices();

  const flagged = useMemo(() => flaggedDomainsOf(openAlertsQuery.data), [openAlertsQuery.data]);
  const providerNames = useMemo(
    () => new Map((providers ?? []).map((p) => [p.id ?? "", p.name || p.id || ""])),
    [providers],
  );
  const knownProviders = useMemo(
    () => new Set((providers ?? []).map((p) => p.id ?? "").filter(Boolean)),
    [providers],
  );

  const notFound = detailQuery.error instanceof ApiError && detailQuery.error.status === 404;

  function renderBody() {
    if (detailQuery.isPending) {
      return (
        <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Timeline"], tab, "Loading query record…")} />
      );
    }
    if (notFound) {
      return <ExpiredQueryNotice recordId={recordId} coverage={coverageQuery.data} go={go} />;
    }
    if (!detailQuery.data) {
      return (
        <div className="tab-body">
          <ReadErrorNote
            severity="critical"
            title="Could not load query record"
            error={detailQuery.error}
            inCard
            onRetry={() => void detailQuery.refetch()}
          />
        </div>
      );
    }

    const detail = detailQuery.data;
    const providersLoaded = providers !== undefined && !checkCatalog.providersError;
    const overview = (
      <QueryOverviewContent
        detail={detail}
        routeFilters={routeFilters}
        coverage={coverageQuery.data}
        edges={edgesQuery.data}
        profiles={profiles}
        bundles={bundles}
        feeds={feeds}
        unifiClients={unifiClientsQuery.data}
        unifiClientsPending={Boolean(detailEdge) && unifiClientsQuery.isPending}
        unifiClientsError={unifiClientsQuery.error}
        knownDevices={knownDevicesQuery.data}
        knownDevicesPending={knownDevicesQuery.isPending}
        knownDevicesError={knownDevicesQuery.error}
        checkCatalog={checkCatalog}
        providerNames={providerNames}
        knownProviders={knownProviders}
        providersLoaded={providersLoaded}
        flagged={flagged}
        go={go}
      />
    );
    const timeline = (
      <LiveQueryTimeline
        detail={detail}
        providerNames={providerNames}
        knownProviders={knownProviders}
        providersLoaded={providersLoaded}
        go={go}
      />
    );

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
    <InspectorShell title="Query details" dismiss={dismiss}>
      {renderBody()}
    </InspectorShell>
  );
}
