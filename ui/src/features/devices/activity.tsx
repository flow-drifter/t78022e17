import * as React from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { QueryView } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { EdgeSelector } from "@/components/patterns/scope";
import { DECISION_COLOR, TimeSeriesChart } from "@/components/charts/time-series";
import { useInvestigation } from "@/components/patterns/investigation";
import { Explain, Figure, Panel } from "@/components/patterns/page";
import { TimeRangeBar } from "@/components/patterns/time-range";
import { Badge } from "@/components/ui/badge";
import { qk } from "@/api/queries";
import { client, unwrap } from "@/api/http";
import type { Window } from "@/api/types";
import { formatCompact, formatPercent } from "@/lib/format";
import { DECISION, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { toUrlInstant, type Resolved, type Zone } from "@/lib/time-range";
import type { QueriesSearch } from "@/features/queries/search";
import { AllowStateBadge } from "@/features/temporary-allows/allow-state";

/** `GET query-summary`: a device's view (`device`) or a profile's (`profile`). */
export function useQuerySummary(subject: { device: string } | { profile: string }, window: Window, edge: string, refetchInterval: number | false = false) {
  return useQuery({
    refetchInterval,
    queryKey: [...qk.querySummary, subject, window, edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/query-summary", { params: { query: { ...subject, window, edge } }, signal })),
    enabled: Object.values(subject)[0] !== "",
  });
}

/** The summary as the client returns it. */
export type QuerySummary = NonNullable<ReturnType<typeof useQuerySummary>["data"]>;

export function TopNames({ title, items, search }: Readonly<{ title: string; items: QuerySummary["top"]; search: QueriesSearch }>) {
  return (
    <Panel title={title}>
      {!items.length ? (
        <p className="text-small text-muted-foreground">None in this time range.</p>
      ) : (
        <ol className="space-y-1 text-body">
          {items.map((it) => (
            <li key={it.key} className="flex items-center justify-between gap-2">
              <Link to="/queries" search={{ ...search, name: it.key, match: "exact" }} className="min-w-0 truncate font-mono text-small underline underline-offset-2">
                <SafeText>{it.key}</SafeText>
              </Link>
              <span className="shrink-0 text-small text-muted-foreground">
                {it.bundle && (
                  <span className="mr-2" title="The bundle that decided most of its blocks">
                    <Mono>{escapeControl(it.bundle)}</Mono>
                  </span>
                )}
                {formatCompact(it.count)}
              </span>
            </li>
          ))}
        </ol>
      )}
    </Panel>
  );
}

function Summary({
  summary,
  search,
  device,
  interval,
  zone,
  onSelectSpan,
  children,
}: {
  summary: QuerySummary;
  search: Record<string, string | undefined>;
  device: boolean;
  interval: Resolved;
  zone: Zone;
  onSelectSpan: (from: Date, to: Date) => void;
  children?: React.ReactNode;
}) {
  const rate = summary.queries ? summary.blocked / summary.queries : null;
  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-3">
        <Figure label="Queries logged" value={formatCompact(summary.queries)} hint="Only queries the profile's query log keeps are counted." />
        <Figure label="Blocked" value={formatCompact(summary.blocked)} />
        <Figure label="Share blocked" value={rate === null ? "—" : formatPercent(rate)} hint={rate === null ? "No queries in this time range" : undefined} />
      </div>
      <Panel title="Decisions over time">
        <TimeSeriesChart
          lines={summary.decisions}
          kind="stacked"
          ariaLabel="Decisions over time"
          specs={[{ match: () => true, label: (l) => label(DECISION, l.labels.decision ?? l.name), color: (l) => DECISION_COLOR[l.labels.decision ?? l.name] }]}
          interval={interval}
          zone={zone}
          onSelectSpan={onSelectSpan}
          selectHint="Drag across the chart to open the queries of that span."
        />
      </Panel>
      <div className="grid gap-4 lg:grid-cols-2">
        <TopNames title="Most asked names" items={summary.top} search={search} />
        <TopNames title="Most blocked names" items={summary.top_blocked} search={{ ...search, decision: "block" }} />
      </div>
      {children}
      <Panel
        title="Temporary allows"
        description={
          <>
            {device ? "Those in force at some time in this range, newest first (the newest 50)." : "Its devices' allows in force at some time in this range, newest first (the newest 50)."} States are as of each edge&apos;s last
            report: an allow whose revoke the edge has not confirmed yet still shows Active here (
            {device ? (
              "a client's Overview"
            ) : (
              <>
                the device&apos;s page in{" "}
                <Link to="/client-devices" className="underline underline-offset-2">
                  Client Devices
                </Link>
              </>
            )}{" "}
            shows it as Revoke requested, and can revoke one).
          </>
        }
      >
        {summary.temporary_allows.length === 0 ? (
          <p className="text-small text-muted-foreground">None.</p>
        ) : (
          <ul className="space-y-1 text-body" aria-label="Temporary allows">
            {summary.temporary_allows.map((a) => (
              <li key={`${a.edge}/${a.allow_id}`} className="flex flex-wrap items-center gap-2">
                <SafeText mono>{a.target}</SafeText> <Badge variant="outline">{escapeControl(a.kind)}</Badge> <AllowStateBadge allow={a} />
                {/* A profile's view lists several devices' allows: whose each is. */}
                {!device && (
                  <span className="text-small">
                    for <SafeText>{a.device ?? a.source_addr ?? "?"}</SafeText>
                  </span>
                )}
                <span className="text-muted-foreground">
                  {a.ended_at ? (
                    <>
                      ended <TimeAgo value={a.ended_at} />
                    </>
                  ) : a.state === "revoked" && a.revoke_acked_at ? (
                    <>
                      confirmed <TimeAgo value={a.revoke_acked_at} />
                    </>
                  ) : (
                    <>
                      until <TimeAgo value={a.expires_at} />
                    </>
                  )}
                </span>
                <span className="text-small text-muted-foreground">
                  on <SafeText>{a.edge}</SafeText>
                </span>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

/**
 * What a device, or a profile's devices, asked for in a time range. One range for every panel
 * (DESIGN §6.1), from the page's investigation; the links to Queries carry it, with the device
 * or the profile. Core's summary read takes a preset window ending now (API-NEEDS A-1), so the
 * range bar offers those windows and has nothing to pause; dragging across the chart opens the
 * queries of exactly that span, which the query list can read.
 */
export function Activity({ subject, edge: fixed, what, children }: Readonly<{
  subject: { device: string } | { profile: string };
  /** The one edge the subject is on: there is none to choose. */
  edge?: string;
  what: string;
  children?: (s: QuerySummary, search: Record<string, string | undefined>, window: Window) => React.ReactNode;
}>) {
  const navigate = useNavigate();
  const requested: { from?: string; to?: string; range?: string } = useSearch({ strict: false });
  const inv = useInvestigation({ sources: ["logs"], windowsOnly: true });
  const window = inv.window ?? "24h";
  const q = useQuerySummary(subject, window, fixed ?? inv.edge, inv.refetchInterval);
  const isDevice = "device" in subject;
  const scope = isDevice ? { device: subject.device } : { profile: subject.profile };
  const links = inv.linkSearch(fixed ? { ...scope, edge: fixed } : scope);
  // The URL asked for an interval this read cannot answer: say so, and offer the list that can.
  const substituted = (requested.from !== undefined && requested.to !== undefined) || (requested.range !== undefined && requested.range !== inv.window);
  return (
    <div className="space-y-4" data-slot="activity">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <TimeRangeBar {...inv.bar} />
        {!fixed && <EdgeSelector value={inv.edge} onChange={inv.setEdge} />}
      </div>
      {substituted && (
        <Explain>
          This summary can only be read for the last hour, 6 hours, 24 hours or 3 days; it shows the last 24 hours. The query list takes any interval:{" "}
          <Link to="/queries" search={{ ...requested, edge: links.edge, ...scope }} className="underline underline-offset-2">
            open the queries of the range you chose
          </Link>
          .
        </Explain>
      )}
      <QueryView query={q} what={what} rows={6}>
        {(s) => (
          <Summary
            summary={s}
            search={links}
            device={isDevice}
            interval={inv.interval}
            zone={inv.zone}
            onSelectSpan={(from, to) => void navigate({ to: "/queries", search: { from: toUrlInstant(from), to: toUrlInstant(to), tz: links.tz, edge: links.edge, ...scope } })}
          >
            {children?.(s, links, window)}
          </Summary>
        )}
      </QueryView>
      <p className="text-small text-muted-foreground">
        <Link to="/queries" search={links} className="underline underline-offset-2">
          See every query in this range
        </Link>
      </p>
    </div>
  );
}
