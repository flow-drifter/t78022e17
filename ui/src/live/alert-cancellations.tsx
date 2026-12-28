// The rules behind two grouped bundle warnings, read a page at a time from
// `GET bundles/{id}/cancellations`, each with its line, a count and a sample. For a cross-feed
// cancellation (#1345), every exception or $badfilter rule of the alert's feed that cancels rules of
// other feeds of its bundle (in a block bundle, only $dnsrewrite exceptions do). For a
// block bundle's unsupported exceptions, every exception that leaves blocks of its own feed in place, with the cause.
import type { ReactNode } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { ALERT_PAGES_GAP_MS, useLoadedPagesRefresh } from "@/api/queries";
import type { Alert, CancellerItem } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { Note, Section } from "../../console/primitives";
import { Loading } from "./loading";
import { fmt } from "../../console/routes";

/** Cancelling rules one page reads. */
const CANCELLERS_PAGE = 50;

/** What the scan found one rule to cancel: a count, a lower bound when it couldn't check every rule, or unproven. */
export function cancelledLabel(item: Pick<CancellerItem, "cancelled" | "proven" | "exhaustive">): string {
  if (!item.proven) return "May cancel rules of other feeds (not proven within the scan's limits)";
  const rules = `${fmt(item.cancelled)} rule${item.cancelled === 1 ? "" : "s"}`;
  return item.exhaustive ? `Cancels ${rules}` : `Cancels at least ${rules}`;
}

/** Why no block of the bundle can carry an exception. */
export const CAUSES: Record<NonNullable<CancellerItem["cause"]>, string> = {
  conditional: "It applies only to some query types, clients or tags, or names $denyallow exceptions",
  regex: "It is a regular expression",
  wildcard: "Its wildcard isn't written like @@||ads*.example.com^, with a fixed name of at least two labels at its end",
  pattern_block: "The block is a wildcard or a regular expression",
  address_text: "It matches part of an address's text",
  too_many: "The block has too many exceptions",
};

/** What an unsupported exception leaves: its cause, and how many blocks stay. */
export function leftOutLabel(
  item: Pick<CancellerItem, "cancelled" | "proven" | "exhaustive" | "own_name" | "cause">,
): string {
  const cause = item.cause ? CAUSES[item.cause] : "It can't be applied";
  if (!item.proven) return `${cause}. Blocks may stay (not proven within the scan's limits)`;
  const s = item.cancelled === 1 ? "" : "s";
  const verb = item.cancelled === 1 ? "s" : "";
  const blocks = `${fmt(item.cancelled)} block${s}`;
  const effect = item.own_name ? `stay${verb} in place` : `still block${verb} some names it exempts`;
  return `${cause}. ${item.exhaustive ? "" : "At least "}${blocks} of this feed ${effect}`;
}

export function BundleCancellations({
  alert,
  unsupported = false,
}: Readonly<{ alert: Alert; unsupported?: boolean }>) {
  const bundle = alert.bundle ?? "";
  const feed = alert.feed ?? "";
  // A feed of a block bundle can have both kinds.
  const warning = unsupported ? "unsupported_exception" : "cross_feed_cancellation";
  const queryKey = ["bundleCancellations", bundle, feed, warning];
  // A build's alert or bundle_version event re-reads a list with more than one page loaded: deferred.
  useLoadedPagesRefresh(queryKey, ALERT_PAGES_GAP_MS);
  const query = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/bundles/{id}/cancellations", {
          params: { path: { id: bundle }, query: { feed, warning, cursor: pageParam, limit: CANCELLERS_PAGE } },
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: Boolean(bundle && feed),
  });
  const noun = unsupported ? "unsupported exceptions" : "cancelling rules";
  const heading = unsupported ? "Unsupported exceptions" : "Cancelling rules";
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
              {unsupported ? leftOutLabel(item) : cancelledLabel(item)}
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
    body = <Loading>Loading…</Loading>;
  } else if (!query.error) {
    body = unscanned ? (
      <p>
        No build of bundle <strong>{escapeControl(bundle)}</strong> has completed since it was created, so its current{" "}
        {noun} are not known yet.
      </p>
    ) : (
      <p>No {noun} are left.</p>
    );
  }

  return (
    <Section title={total === undefined ? heading : `${heading} (${fmt(total)})`}>
      {unsupported ? (
        <p>
          Bundle <strong>{escapeControl(bundle)}</strong> blocks some names that feed{" "}
          <strong>{escapeControl(feed)}</strong> exempts on its own. To allow one, add it to an allow bundle.
        </p>
      ) : (
        <p>
          These rules in feed <strong>{escapeControl(feed)}</strong> undo rules that other feeds of bundle{" "}
          <strong>{escapeControl(bundle)}</strong> add.
        </p>
      )}
      {query.error && (
        <div role="alert">
          <Note
            severity="warning"
            title={items.length > 0 ? `Could not refresh or load more ${noun}` : `Could not load the ${noun}`}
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
