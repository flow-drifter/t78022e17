// The cancelling rules behind a grouped cross-feed cancellation warning (#1345): every exception
// or $badfilter rule of the alert's feed that cancels rules of other feeds of its bundle, with its
// line, its count and a sample of what it cancels, read a page at a time from
// `GET bundles/{id}/cancellations`.
import type { ReactNode } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { ALERT_PAGES_GAP_MS, useLoadedPagesRefresh } from "@/api/queries";
import type { Alert, CancellerItem } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { Note, Section } from "../../console/primitives";
import { fmt } from "../../console/routes";

/** Cancelling rules one page reads. */
const CANCELLERS_PAGE = 50;

/** What the scan found one rule to cancel: a count, a lower bound when it couldn't check every rule, or unproven. */
export function cancelledLabel(item: Pick<CancellerItem, "cancelled" | "proven" | "exhaustive">): string {
  if (!item.proven) return "May cancel rules of other feeds (not proven within the scan's limits)";
  const rules = `${fmt(item.cancelled)} rule${item.cancelled === 1 ? "" : "s"}`;
  return item.exhaustive ? `Cancels ${rules}` : `Cancels at least ${rules}`;
}

export function CrossFeedCancellations({ alert }: Readonly<{ alert: Alert }>) {
  const bundle = alert.bundle ?? "";
  const feed = alert.feed ?? "";
  const queryKey = ["bundleCancellations", bundle, feed];
  // A build's alert or bundle_version event re-reads a list with more than one page loaded: deferred.
  useLoadedPagesRefresh(queryKey, ALERT_PAGES_GAP_MS);
  const query = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/bundles/{id}/cancellations", {
          params: { path: { id: bundle }, query: { feed, cursor: pageParam, limit: CANCELLERS_PAGE } },
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: Boolean(bundle && feed),
  });
  const items = query.data?.pages.flatMap((p) => p.items) ?? [];
  // No build of the bundle as defined now has completed (a bundle id reused, or only failed builds
  // since it was created): an empty list is not a clean scan.
  const unscanned = query.data?.pages[0]?.scanned === false;
  const total = unscanned ? undefined : query.data?.pages[0]?.total;
  let body: ReactNode = null;
  if (items.length > 0) {
    body = (
      <ul className="sample-list">
        {items.map((item) => (
          <li key={item.id}>
            <span className="sample-meta">
              {item.line != null && <>Line {fmt(item.line)} · </>}
              {cancelledLabel(item)}
            </span>
            <code>{item.rule == null ? "No longer in the feed" : escapeControl(item.rule)}</code>
            {item.sample.length > 0 && <span className="sample-meta">For example</span>}
            {item.sample.map((s) => (
              <code key={s}>{escapeControl(s)}</code>
            ))}
          </li>
        ))}
      </ul>
    );
  } else if (query.isPending) {
    body = <p>Loading…</p>;
  } else if (unscanned) {
    body = (
      <p>
        No build of bundle <strong>{escapeControl(bundle)}</strong> has completed since it was created, so its current
        cancelling rules are not known yet.
      </p>
    );
  } else if (!query.error) {
    body = <p>No cancelling rules are left.</p>;
  }

  return (
    <Section title={total === undefined ? "Cancelling rules" : `Cancelling rules (${fmt(total)})`}>
      <p>
        Exceptions and <code>$badfilter</code> rules in feed <strong>{escapeControl(feed)}</strong> undo rules that
        other feeds of bundle <strong>{escapeControl(bundle)}</strong> add.
      </p>
      {query.error && (
        <div role="alert">
          <Note
            severity="warning"
            title={items.length > 0 ? "Could not refresh or load more cancelling rules" : "Could not load the cancelling rules"}
            action={
              <button
                type="button"
                className="text-link"
                disabled={query.isFetching}
                onClick={() => {
                  if (query.isFetchNextPageError) {
                    void query.fetchNextPage();
                  } else {
                    void query.refetch();
                  }
                }}
              >
                Retry
              </button>
            }
          >
            <p>{escapeControl(errorMessage(query.error))}</p>
          </Note>
        </div>
      )}
      {body}
      {items.length > 0 && query.hasNextPage && (
        <div className="live-banner-actions">
          <button
            type="button"
            className="action secondary"
            disabled={query.isFetching}
            onClick={() => void query.fetchNextPage()}
          >
            {query.isFetchingNextPage ? "Loading…" : "Load more"}
          </button>
        </div>
      )}
    </Section>
  );
}
