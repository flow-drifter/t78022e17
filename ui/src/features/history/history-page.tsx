// History: who changed which object or setting, newest first (core's change journal). One page
// for every kind of object, until each object's own page can show its history (API-NEEDS A-32).
import * as React from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { qk, useSettings } from "@/api/queries";
import type { ConfigChange } from "@/api/types";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, PageHeader, Panel } from "@/components/patterns/page";
import { ErrorState, PagedListError } from "@/components/patterns/states";
import { JsonBlock, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { formatSeconds, formatTime, humanize, parseDuration } from "@/lib/format";

/** The region the open change is shown in. */
const DETAIL_ID = "history-change";

export function HistoryPage() {
  const q = useInfiniteQuery({
    queryKey: qk.changes,
    queryFn: ({ pageParam, signal }) => unwrap(client.GET("/api/ui/v1/config-changes", { params: { query: { cursor: pageParam, limit: 100 } }, signal })),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
  });
  const settings = useSettings();
  const kept = parseDuration(settings.data?.settings.retention?.config_changes);
  const [open, setOpen] = React.useState<number | null>(null);
  const items: ConfigChange[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  const shown = items.find((c) => c.id === open);
  // The change opens under the list, which can be long: its button names the region it shows
  // (aria-controls), and the focus moves there, which also brings it into view. Hiding it from
  // there returns the focus to the row's button.
  const detail = React.useRef<HTMLDivElement>(null);
  const shownId = shown?.id;
  React.useEffect(() => {
    if (shownId !== undefined) detail.current?.focus();
  }, [shownId]);
  const hide = () => {
    const id = open;
    setOpen(null);
    if (id !== null) window.setTimeout(() => document.getElementById(`change-button-${id}`)?.focus(), 0);
  };
  const columns: Column<ConfigChange>[] = [
    { id: "at", header: "When", priority: "primary", cell: (c) => <span className="tabular-nums sm:whitespace-nowrap">{formatTime(c.at)}</span> },
    {
      id: "what",
      header: "What changed",
      priority: "primary",
      cell: (c) => (
        <span>
          {humanize(c.entity)} <SafeText mono>{c.entity_id}</SafeText>
        </span>
      ),
    },
    { id: "from", header: "From address", priority: "detail", from: "md", cell: (c) => (c.source_ip ? <SafeText mono className="break-all">{c.source_ip}</SafeText> : <span className="text-muted-foreground">Not recorded</span>) },
    {
      id: "show",
      header: "Change",
      headerHidden: true,
      priority: "action",
      align: "right",
      cell: (c) => (
        <Button type="button" variant="outline" size="sm" className="max-sm:h-auto max-sm:max-w-full max-sm:py-1 max-sm:whitespace-normal" id={`change-button-${c.id}`} aria-expanded={open === c.id} aria-controls={open === c.id ? DETAIL_ID : undefined} onClick={() => setOpen(open === c.id ? null : c.id)}>
          {open === c.id ? "Hide the change" : "Show the change"}
        </Button>
      ),
    },
  ];
  return (
    <div>
      <PageHeader
        title="History"
        description={`Every change to the configuration, newest first: which object or setting, when, and from which address. Secret values and other credentials are left out of what is recorded.${kept !== null ? ` Changes are kept for ${formatSeconds(kept)} (Settings, Retention).` : ""}`}
      />
      {q.data === undefined ? (
        q.error ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : (
          <Skeleton className="h-48 w-full" aria-label="Loading" />
        )
      ) : (
        <div className="space-y-3">
          {/* Once rows show, a failed refresh or "Load more" keeps them, and the open change. */}
          <PagedListError query={q} placement="top" what="more changes" />
          <CollectionTable
            label="Changes to the configuration"
            columns={columns}
            rows={items}
            rowKey={(c) => String(c.id)}
            rowLabel={(c) => `the change to ${c.entity} ${c.entity_id}`}
            empty={<Empty title="No changes are recorded">Nothing was changed within the time changes are kept for.</Empty>}
          />
          <PagedListError query={q} placement="bottom" what="more changes" />
          {q.hasNextPage && (
            <Button variant="outline" onClick={() => void q.fetchNextPage()} disabled={q.isFetching}>
              {q.isFetchingNextPage ? "Loading…" : "Load older changes"}
            </Button>
          )}
          {shown && (
            <div id={DETAIL_ID} ref={detail} tabIndex={-1} className="rounded-lg outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50">
              <Panel
                title={`Change to ${humanize(shown.entity).toLowerCase()} ${shown.entity_id}`}
                description={`${formatTime(shown.at)}. What the change replaced and with what, as core recorded it.`}
                actions={
                  <Button type="button" variant="outline" size="sm" onClick={hide}>
                    Hide the change
                  </Button>
                }
              >
                <JsonBlock value={shown.diff} />
              </Panel>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
