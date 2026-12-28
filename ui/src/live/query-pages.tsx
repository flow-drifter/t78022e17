import { useState, type ReactNode } from "react";
import { CursorPagination } from "../../console/table";

type PagedQuery<T> = Readonly<{
  data: { pages: readonly Readonly<{ items: T[]; next_cursor?: string | null }>[] } | undefined;
  isFetching: boolean;
  fetchNextPage: () => Promise<unknown>;
}>;

/**
 * One page of a list that Core returns in pages, and its pager. The next page is read when it is
 * first asked for; the current one stays until it is there.
 */
export function useQueryPages<T>(query: PagedQuery<T>, noun: string): { items: readonly T[]; pager: ReactNode } {
  const [wanted, setWanted] = useState(0);
  const pages = query.data?.pages ?? [];
  let at = Math.min(wanted, Math.max(0, pages.length - 1));
  // A refresh can empty the last page. The list isn't empty then, so go back to one with rows.
  while (at > 0 && pages[at]?.items.length === 0) at -= 1;
  const page = pages[at];
  return {
    items: page?.items ?? [],
    pager: page && (
      <CursorPagination
        noun={noun}
        stack={Array.from({ length: at }, () => "")}
        nextCursor={page.next_cursor}
        shown={page.items.length}
        disabled={query.isFetching}
        onChange={(stack) => {
          if (stack.length >= pages.length) void query.fetchNextPage();
          setWanted(stack.length);
        }}
      />
    ),
  };
}
