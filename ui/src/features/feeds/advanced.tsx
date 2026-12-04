// A feed's Advanced tab (DESIGN §3: last): its history over the page's one time range, with the
// update gates drawn as limits where a chart shows what they judge; for a provider's feed, when
// Picket has learned that it changes, and its own checks.
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { MetricPanel } from "@/components/charts/metric-panel";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import type { Investigation } from "@/components/patterns/investigation";
import { Empty, Facts, Panel } from "@/components/patterns/page";
import { ErrorState, LoadingState, PagedListError, QueryView } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { TimeRangeBar } from "@/components/patterns/time-range";
import { client, unwrap } from "@/api/http";
import { qk } from "@/api/queries";
import type { ChartLine, FeedDef, FeedStatus } from "@/api/types";
import { formatBytes, formatNumber, formatSeconds, formatTime } from "@/lib/format";
import { RULE_TYPE, label } from "@/lib/terms";
import { CheckError } from "./check-error";
import { useFeedStatus } from "./data";

/** When Picket expects the feed's file to change, learned from every successful check. */
/**
 * How soon a change is noticed, over the population core states (API-NEEDS A-29): the figures
 * cover only the changes whose time the source states exactly, so the sentence says how many.
 */
export function delayText(d: FeedStatus["delay"]): string {
  const { exact, interval_only } = d.sample;
  const over = `over the last ${formatSeconds(d.window_s)}`;
  const left = interval_only > 0 ? `; ${formatNumber(interval_only)} more known only to fall between two checks are not counted` : "";
  if (d.median_s == null || exact === 0) {
    return interval_only > 0 ? `Not known: no change ${over} has an exact time at the source${left}` : `Not known yet: no change seen ${over}`;
  }
  const p90 = d.p90_s != null ? `, ${formatSeconds(d.p90_s)} (9 of 10)` : "";
  return `${formatSeconds(d.median_s)} (half of the changes)${p90}, from ${formatNumber(exact)} ${exact === 1 ? "change" : "changes"} with an exact time ${over}${left}`;
}

function LearnedSchedule({ feed }: { feed: FeedDef }) {
  const id = feed.id ?? "";
  const status = useFeedStatus(id);
  const schedule = useQuery({
    queryKey: qk.feed(id, "schedule"),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feeds/{id}/schedule", { params: { path: { id } }, signal })),
  });
  return (
    <Panel title="When it changes" description="Learned from every successful check, so that the provider is asked when a change is likely and not more often.">
      <QueryView query={status} what="This feed's learned schedule" rows={4}>
        {(s) => (
          <Facts
            items={[
              ["Pattern", s.pattern ? <SafeText>{s.pattern}</SafeText> : "None learned yet"],
              ["Next time a change is expected", s.next_ask ? <TimeAgo value={s.next_ask} /> : "Not known"],
              ["A change is usually noticed within", delayText(s.delay)],
              ["Period", schedule.data?.period_s ? formatSeconds(schedule.data.period_s) : "None"],
              ["Kind of pattern", schedule.data?.kind ?? "Not stated"],
              ["Checks per period the planner chose (k)", schedule.data?.k ?? s.k ?? "Not stated"],
            ]}
          />
        )}
      </QueryView>
    </Panel>
  );
}

/** The feed's own checks: each time its file was asked for. Kept for 60 days. */
function CheckHistory({ feedId }: { feedId: string }) {
  const q = useInfiniteQuery({
    queryKey: qk.feed(feedId, "checks"),
    queryFn: ({ pageParam, signal }) => unwrap(client.GET("/api/ui/v1/feeds/{id}/checks", { params: { path: { id: feedId }, query: { cursor: pageParam, limit: 100 } }, signal })),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
  });
  const items = q.data?.pages.flatMap((p) => p.items) ?? [];
  type Check = (typeof items)[number];
  const columns: Column<Check>[] = [
    { id: "when", header: "When", priority: "primary", cell: (c) => formatTime(c.t) },
    {
      id: "result",
      header: "Result",
      priority: "status",
      cell: (c) =>
        c.ok ? (
          <StatusText tone="ok">{c.changed ? "Succeeded: the file had changed" : c.changed === false ? "Succeeded: no change" : "Succeeded"}</StatusText>
        ) : (
          <span className="flex min-w-0 flex-col gap-0.5">
            <StatusText tone="critical">Failed</StatusText>
            <CheckError error={c.error} refusal={c.archive_refusal} className="text-caption text-muted-foreground" />
          </span>
        ),
    },
    { id: "method", header: "How it was asked", priority: "detail", from: "md", cell: (c) => <SafeText>{c.method}</SafeText> },
    { id: "bytes", header: "Downloaded", priority: "detail", from: "lg", align: "right", cell: (c) => formatBytes(c.bytes) },
    { id: "ms", header: "Took", priority: "detail", from: "lg", align: "right", cell: (c) => (c.duration_ms != null ? `${formatNumber(c.duration_ms)} ms` : "Not stated") },
  ];
  return (
    <Panel title="Check history" description="Each time this feed's file was asked for. Kept for 60 days." flush>
      <PagedListError query={q} placement="top" what="The checks" />
      {q.isPending ? (
        <LoadingState rows={6} className="m-4" />
      ) : q.error && items.length === 0 ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} className="m-4" />
      ) : (
        <CollectionTable
          label="Feed checks"
          columns={columns}
          rows={items}
          rowKey={(c) => String(c.id)}
          rowLabel={(c) => `the check of ${formatTime(c.t)}`}
          empty={<Empty title="No checks yet." className="m-4" />}
          more={{ hasMore: q.hasNextPage, loading: q.isFetching, onMore: () => void q.fetchNextPage(), label: "Load more checks" }}
        />
      )}
    </Panel>
  );
}

export function FeedAdvanced({ feed, inv }: { feed: FeedDef; inv: Investigation }) {
  const id = feed.id ?? "";
  const mine = (ls: ChartLine[]) => ls.filter((l) => l.labels.feed === id);
  // A feed's series are core's: the same whichever edge the page is scoped to.
  const core = { ...inv, edge: "all" };
  const gates = feed.update_gates ?? {};
  const limits = feed.provider
    ? [
        ...(gates.min_entries != null ? [{ kind: "limit" as const, label: "Fewest entries an update may have", value: gates.min_entries }] : []),
        ...(gates.max_entries != null ? [{ kind: "limit" as const, label: "Most entries an update may have", value: gates.max_entries }] : []),
      ]
    : [];
  return (
    <div className="space-y-4">
      <TimeRangeBar {...inv.bar} />
      <div className="grid gap-4 xl:grid-cols-2">
        <MetricPanel
          title="Entries per rule type"
          description={limits.length > 0 ? "The limits are the feed's entry-count gates, which judge an update's entries over all rule types." : undefined}
          series={["feed_records"]}
          investigation={core}
          transform={mine}
          boundaries={limits.length > 0 ? limits : undefined}
          specs={[{ match: () => true, label: (l) => (l.labels.type ? label(RULE_TYPE, l.labels.type) : "All") }]}
        />
        <MetricPanel
          title="Entries added and removed"
          series={["feed_records_added", "feed_records_deleted"]}
          investigation={core}
          transform={mine}
          specs={[
            { match: (l) => l.name === "feed_records_added", label: (l) => `added: ${l.labels.type ? label(RULE_TYPE, l.labels.type) : "all"}` },
            { match: (l) => l.name === "feed_records_deleted", label: (l) => `removed: ${l.labels.type ? label(RULE_TYPE, l.labels.type) : "all"}` },
          ]}
        />
        <MetricPanel
          title="Checks, unreadable lines and held updates"
          series={["feed_checks", "feed_parse_errors", "feed_held_runs"]}
          investigation={core}
          transform={mine}
          specs={[
            { match: (l) => l.name === "feed_checks", label: (l) => `checks: ${l.labels.result ?? "all"}` },
            { match: (l) => l.name === "feed_parse_errors", label: "unreadable lines" },
            { match: (l) => l.name === "feed_held_runs", label: "held updates" },
          ]}
        />
        <MetricPanel
          title="Queries its entries matched"
          description="Decided: an entry of this feed decided the reply. Also matched: another entry decided it."
          series={["feed_hits"]}
          investigation={core}
          transform={mine}
          specs={[{ match: () => true, label: (l) => (l.labels.role === "decisive" ? "decided" : l.labels.role === "also_matched" ? "also matched" : (l.labels.role ?? "matched")) }]}
        />
      </div>
      {feed.provider && <LearnedSchedule feed={feed} />}
      {feed.provider && <CheckHistory feedId={id} />}
    </div>
  );
}
