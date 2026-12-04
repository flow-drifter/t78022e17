// A feed's entries (DESIGN §5 collection inside an object page): the rules it holds now, as
// first seen, searched by core. An entry that decides one name or address can be allowed from
// here, which appends an allow line to a manual list.
import * as React from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { SearchIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, Panel } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { ErrorState, LoadingState, PagedListError } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { client, unwrap } from "@/api/http";
import { qk } from "@/api/queries";
import type { QueryParams } from "@/api/types";
import { formatTime } from "@/lib/format";
import { RULE_TYPE, label } from "@/lib/terms";
import { AppendRuleButton } from "@/features/bundles/append-rule";
import { RULE_TYPES, entryName } from "./data";

type TypeFilter = NonNullable<QueryParams<"listFeedEntries">["rule_type"]> | "all";

export function Entries({ feedId }: { feedId: string }) {
  const [q, setQ] = React.useState("");
  const [applied, setApplied] = React.useState("");
  const [type, setType] = React.useState<TypeFilter>("all");
  const query = useInfiniteQuery({
    queryKey: qk.feed(feedId, `entries:${type}:${applied}`),
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/feeds/{id}/entries", {
          params: { path: { id: feedId }, query: { cursor: pageParam, limit: 200, q: applied || undefined, rule_type: type === "all" ? undefined : type } },
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
  });
  const items = query.data?.pages.flatMap((p) => p.items) ?? [];
  type Entry = (typeof items)[number];
  const columns: Column<Entry>[] = [
    {
      id: "rule",
      header: "Rule",
      priority: "primary",
      cell: (e) => (
        <span className="flex min-w-0 flex-col gap-0.5">
          <SafeText mono>{e.raw}</SafeText>
          {e.dropped_at && <span className="text-caption text-muted-foreground">Missing from the source since {formatTime(e.dropped_at)}; kept until its lifetime ends</span>}
        </span>
      ),
    },
    { id: "type", header: "Rule type", priority: "status", cell: (e) => label(RULE_TYPE, e.rule_type) },
    { id: "seen", header: "First seen", priority: "detail", from: "md", cell: (e) => formatTime(e.first_seen_at) },
    { id: "line", header: "Line", priority: "detail", from: "lg", align: "right", cell: (e) => (e.line_no ?? "Not stated") },
    { id: "kind", header: "Kind", priority: "detail", from: "xl", cell: (e) => <span className="font-mono text-small">{e.kind}</span> },
    { id: "allow", header: "Action", priority: "action", cell: (e) => (entryName(e) !== null ? <AppendRuleButton purpose="allow" name={entryName(e) ?? ""} /> : null) },
  ];
  return (
    <Panel title="Entries" description="The rules the feed holds now, with when each was first seen. Allow appends an allow line for the entry's name to a manual list." flush>
      <form
        role="search"
        aria-label="Search this feed's entries"
        className="flex flex-wrap items-end gap-2 px-4 pb-3"
        onSubmit={(e) => {
          e.preventDefault();
          setApplied(q.trim());
        }}
      >
        <label className="flex min-w-0 flex-col gap-1 text-small text-muted-foreground">
          Text in the rule
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="ads.example" className="h-9 w-64 max-w-full" aria-label="Search entries" />
        </label>
        <label className="flex flex-col gap-1 text-small text-muted-foreground">
          Rule type
          <IdSelect aria-label="Rule type" value={type} onChange={(v) => setType((v ?? "all") as TypeFilter)} options={[{ value: "all", label: "All rule types" }, ...RULE_TYPES.map((t) => ({ value: t, label: label(RULE_TYPE, t) }))]} className="h-9 w-44" />
        </label>
        <Button type="submit" variant="outline" size="sm" className="h-9">
          <SearchIcon /> Search
        </Button>
      </form>
      <PagedListError query={query} placement="top" what="The entries" />
      {query.isPending ? (
        <LoadingState rows={6} className="m-4" />
      ) : query.error && items.length === 0 ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} className="m-4" />
      ) : (
        <CollectionTable
          label="Entries"
          columns={columns}
          rows={items}
          rowKey={(e) => String(e.id)}
          rowLabel={(e) => e.raw}
          empty={
            <Empty title={applied || type !== "all" ? "No entry matches." : "No entries."} className="m-4">
              {applied || type !== "all" ? "Try another text or rule type." : "The feed holds no rules yet: its first accepted update fills it."}
            </Empty>
          }
          more={{ hasMore: query.hasNextPage, loading: query.isFetching, onMore: () => void query.fetchNextPage(), label: "Load more entries" }}
        />
      )}
    </Panel>
  );
}
