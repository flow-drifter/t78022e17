// A feed provider's Activity (DESIGN §6.1): its checks, newest first, and a chart of them. Core
// keeps no series of a provider's activity yet (API need A-14), so the chart is drawn from the
// checks read into the table and says how far back that reaches.
import * as React from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { TimeSeriesChart } from "@/components/charts/time-series";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, Explain, Panel } from "@/components/patterns/page";
import { ErrorState, LoadingState, PagedListError } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { client, unwrap } from "@/api/http";
import { qk } from "@/api/queries";
import type { ChartLine } from "@/api/types";
import { formatNumber, formatSeconds, formatTime } from "@/lib/format";
import { CheckError } from "@/features/feeds/check-error";
import { CHECK_CAUSE, checksPerHour } from "./data";

interface Check {
  id: number;
  t: string;
  cause: string;
  ok: boolean;
  duration_ms?: number | null;
  error?: string | null;
  archive_refusal?: string | null;
}

const COLUMNS: Column<Check>[] = [
  { id: "t", header: "When", priority: "primary", cell: (c) => <span className="whitespace-nowrap tabular-nums">{formatTime(c.t)}</span> },
  { id: "result", header: "Result", priority: "status", cell: (c) => (c.ok ? <StatusText tone="ok">Worked</StatusText> : <StatusText tone="critical">Failed</StatusText>) },
  { id: "cause", header: "Why it ran", priority: "detail", from: "sm", cell: (c) => CHECK_CAUSE[c.cause] ?? c.cause },
  { id: "took", header: "Took", priority: "detail", from: "md", align: "right", cell: (c) => (c.duration_ms === null || c.duration_ms === undefined ? <span className="text-muted-foreground">Not recorded</span> : formatSeconds(c.duration_ms / 1000)) },
  { id: "error", header: "Error", priority: "detail", from: "md", cell: (c) => (c.error ? <CheckError error={c.error} refusal={c.archive_refusal} /> : <span className="text-muted-foreground">None</span>) },
];

const SPECS = [
  { match: (l: ChartLine) => l.name === "worked", label: "Worked", color: "var(--chart-3)" },
  { match: (l: ChartLine) => l.name === "failed", label: "Failed", color: "var(--chart-2)" },
];

/** A count of checks: the axis names whole numbers only, so a tick between two of them has no label. */
const wholeChecks = (v: number) => (Number.isInteger(v) ? formatNumber(v) : "");

export function ProviderActivity({ id }: { id: string }) {
  const q = useInfiniteQuery({
    queryKey: qk.provider(id, "checks"),
    queryFn: ({ pageParam, signal }) => unwrap(client.GET("/api/ui/v1/feed-providers/{id}/checks", { params: { path: { id }, query: { cursor: pageParam, limit: 100 } }, signal })),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
  });
  const items: Check[] = React.useMemo(() => q.data?.pages.flatMap((p) => p.items) ?? [], [q.data]);
  const lines = React.useMemo(() => checksPerHour(items), [items]);
  if (q.data === undefined) return q.error ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : <LoadingState rows={6} />;
  const oldest = items.at(-1);
  const failed = items.filter((c) => !c.ok).length;
  return (
    <div className="space-y-4">
      <Panel
        title="Checks per hour"
        description={
          oldest
            ? `From the ${formatNumber(items.length)} newest checks, back to ${formatTime(oldest.t)}: ${formatNumber(failed)} failed.${q.hasNextPage ? " Load more checks below to reach further back." : " That is every check kept."}`
            : undefined
        }
      >
        {items.length === 0 ? (
          <p className="text-body text-muted-foreground">No checks yet, so there is nothing to draw.</p>
        ) : (
          <TimeSeriesChart lines={lines} specs={SPECS} kind="area" ariaLabel="Checks per hour, worked and failed" format={wholeChecks} height={180} />
        )}
        <Explain className="mt-3">
          An hour without a check shows as zero here. Whether the provider was off, paused by a rate limit or simply had nothing due then is not recorded per hour, and neither are its feeds' updates over time: that needs core to keep the
          provider's activity (API need A-14). A feed's own updates are on the feed's page.
        </Explain>
      </Panel>
      <Panel flush title="Check history" description="Every check of the provider, newest first. Core keeps them for 60 days.">
        <PagedListError query={q} placement="top" what="more checks" />
        <CollectionTable
          label="Provider checks"
          columns={COLUMNS}
          rows={items}
          rowKey={(c) => String(c.id)}
          rowLabel={(c) => formatTime(c.t)}
          empty={
            <Empty title="No checks yet." className="m-4">
              The first check runs soon after the provider is created or turned on.
            </Empty>
          }
          more={{ hasMore: q.hasNextPage, loading: q.isFetching, onMore: () => void q.fetchNextPage(), label: "Load more checks" }}
        />
        <PagedListError query={q} placement="bottom" what="more checks" />
      </Panel>
    </div>
  );
}
