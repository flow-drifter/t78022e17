// Pure page merging, window pruning, boundary revalidation, gap bridging, and duplicate-page guards
// for `usePagedList` (kept separate from React / TanStack QueryClient lifecycle orchestration).
import type { InfiniteData } from "@tanstack/react-query";

/** A page of a list, newest first: each next page starts after the previous page's last row. */
export interface ListPage {
  items: unknown[];
  next_cursor?: string | null;
}

export type ListData<P extends ListPage> = InfiniteData<P, string | undefined>;

/**
 * Per-committed-`pages[0]` metadata used only by bounded (`keep`-enabled) paged lists:
 * - `merged`: page 0 holds merged rows beyond a single server page, so refreshes continue using
 *   head-merge semantics even when pruning leaves one page.
 * - `checkpoints`: server `next_cursor` checkpoints absorbed into page 0 (`rowKey -> cursor`) so
 *   pruning inside page 0 can revalidate from the nearest preceding server cursor.
 * - `revisit`: cursor to revisit on subsequent refreshes after an empty boundary read dropped the
 *   boundary page, so late records arriving below the last retained row remain reachable.
 * - `pending`: cursor where a capped boundary reread paused before a provisional preserved tail
 *   page, so subsequent refreshes advance through large late bursts without dropping history.
 */
export interface HeadMeta {
  merged: boolean;
  checkpoints: Map<string, string>;
  revisit?: { cursor: string; afterKey: string };
  pending?: { cursor: string; afterKey: string; authoritative?: boolean; resyncGen?: number };
}

const headMeta = new WeakMap<object, HeadMeta>();

export function rememberHeadMeta(page: ListPage, meta: HeadMeta): void {
  headMeta.set(page, meta);
}

export function forgetHeadMeta(page: unknown): boolean {
  return page !== null && typeof page === "object" && headMeta.delete(page);
}

export const DUPLICATE_CURSOR_ERROR = "The server repeated a pagination cursor. Retry to refresh the list.";

const MAX_BOUNDARY_PAGES = 8;

export function hasPreservedHeadMeta(first: unknown): boolean {
  if (first == null || typeof first !== "object") return false;
  const meta = headMeta.get(first);
  return meta !== undefined && (meta.merged || meta.revisit !== undefined || meta.pending !== undefined);
}

export function hasPendingAuthoritativeGap(first: unknown): boolean {
  if (first == null || typeof first !== "object") return false;
  return headMeta.get(first)?.pending?.authoritative === true;
}

/** Validates intra-page row uniqueness and optional collision against already-accepted prefix keys without mutating `seen`. */
export function collectUniqueRowKeys<P extends ListPage>(
  items: P["items"],
  rowKey: (row: P["items"][number]) => string,
  seen?: ReadonlySet<string>,
): Set<string> {
  const pageKeys = new Set<string>();
  for (const row of items) {
    const key = rowKey(row);
    if (pageKeys.has(key) || seen?.has(key)) throw new Error(DUPLICATE_CURSOR_ERROR);
    pageKeys.add(key);
  }
  return pageKeys;
}

function pickCheckpoints<R>(source: Map<string, string> | undefined, items: R[], rowKey: (row: R) => string): Map<string, string> {
  const next = new Map<string, string>();
  if (!source || source.size === 0) return next;
  const kept = new Set(items.map(rowKey));
  for (const [k, v] of source) {
    if (kept.has(k)) next.set(k, v);
  }
  return next;
}

function prunePage<P extends ListPage>(page: P | undefined, keep: (row: P["items"][number]) => boolean): { page?: P; dropped: boolean } {
  if (!page) return { dropped: false };
  const items = page.items.filter(keep);
  const dropped = items.length < page.items.length;
  if (items.length === 0) return { dropped };
  return { page: dropped ? { ...page, items } : page, dropped };
}

/**
 * Drops rows failing `keep` from loaded pages (newest first), removing pages that become empty.
 * Once any row is pruned, the last retained page's `next_cursor` is cleared as well so pagination
 * stops at the pruned boundary; when every loaded row passes `keep`, the pages and cursor stay
 * intact so pagination within the retained window continues.
 */
export function prunePages<P extends ListPage>(data: ListData<P>, keep: (row: NoInfer<P>["items"][number]) => boolean): ListData<P> {
  const pages: P[] = [];
  const pageParams: (string | undefined)[] = [];
  let dropped = false;
  for (let i = 0; i < data.pages.length; i++) {
    const res = prunePage(data.pages[i], keep);
    if (res.dropped) dropped = true;
    if (!res.page) continue;
    pages.push(res.page);
    pageParams.push(data.pageParams[i]);
  }
  if (!dropped) return data;
  if (pages.length === 0) {
    const first = data.pages[0];
    return first ? { pages: [{ ...first, items: [], next_cursor: null }], pageParams: [data.pageParams[0]] } : data;
  }
  const last = pages.at(-1);
  if (last && last.next_cursor != null) {
    pages[pages.length - 1] = { ...last, next_cursor: null };
  }
  return { pages, pageParams };
}

interface PagePos {
  pageIndex: number;
  rowIndex: number;
}

function findOverlap<P extends ListPage>(
  pages: readonly (P | undefined)[],
  fresh: ReadonlySet<string>,
  rowKey: (row: P["items"][number]) => string,
): PagePos | null {
  for (let m = pages.length - 1; m >= 0; m--) {
    const page = pages[m];
    if (!page) continue;
    for (let i = page.items.length - 1; i >= 0; i--) {
      if (fresh.has(rowKey(page.items[i]))) return { pageIndex: m, rowIndex: i };
    }
  }
  return null;
}

function collectCheckpoints<P extends ListPage>(
  pages: readonly (P | undefined)[],
  absorbedThrough: number,
  headTail: P["items"][number] | undefined,
  headNextCursor: string,
  prevCheckpoints: Map<string, string> | undefined,
  mergedItems: P["items"],
  rowKey: (row: P["items"][number]) => string,
): Map<string, string> {
  const combined = new Map<string, string>(prevCheckpoints);
  for (let p = 0; p <= absorbedThrough; p++) {
    const absorbed = pages[p];
    const tail = absorbed?.items.at(-1);
    if (tail !== undefined && absorbed?.next_cursor != null) combined.set(rowKey(tail), absorbed.next_cursor);
  }
  if (headTail !== undefined) combined.set(rowKey(headTail), headNextCursor);
  return pickCheckpoints(combined, mergedItems, rowKey);
}

function preserveRevisit<P extends ListPage>(
  prevRevisit: HeadMeta["revisit"],
  lastPage: P,
  rowKey: (row: P["items"][number]) => string,
): HeadMeta["revisit"] {
  if (!prevRevisit || lastPage.next_cursor != null) return undefined;
  const lastItem = lastPage.items.at(-1);
  return lastItem !== undefined && rowKey(lastItem) === prevRevisit.afterKey ? prevRevisit : undefined;
}

function findPendingSplit<P extends ListPage>(
  pending: HeadMeta["pending"],
  pages: readonly P[],
  rowKey: (row: P["items"][number]) => string,
): number {
  if (!pending) return -1;
  for (let i = 0; i < pages.length - 1; i++) {
    const page = pages[i];
    const tail = page?.items.at(-1);
    if (tail !== undefined && page?.next_cursor === pending.cursor && rowKey(tail) === pending.afterKey) return i;
  }
  return -1;
}

function carryPending<P extends ListPage>(
  prevPending: HeadMeta["pending"],
  oldPages: readonly P[],
  overlapPageIndex: number,
  mergedPage: P,
  nextPages: readonly P[],
  rowKey: (row: P["items"][number]) => string,
): HeadMeta["pending"] {
  if (!prevPending) return undefined;
  if (findPendingSplit(prevPending, nextPages, rowKey) !== -1) return prevPending;
  if (overlapPageIndex !== findPendingSplit(prevPending, oldPages, rowKey)) return undefined;
  if (mergedPage.next_cursor == null || nextPages.at(-1) === mergedPage) return undefined;
  const tail = mergedPage.items.at(-1);
  if (tail === undefined) return undefined;
  return {
    cursor: mergedPage.next_cursor,
    afterKey: rowKey(tail),
    authoritative: prevPending.authoritative,
    resyncGen: prevPending.resyncGen,
  };
}

function mergeHead<P extends ListPage>(
  data: ListData<P>,
  head: P,
  rowKey: (row: P["items"][number]) => string,
): { data: ListData<P>; meta: HeadMeta; disjoint: boolean; overlapPageIndex: number; headKeys: Set<string> } {
  const headKeys = collectUniqueRowKeys(head.items, rowKey);
  const first = data.pageParams[0];
  const headTail = head.items.at(-1);
  const aloneCheckpoints = new Map<string, string>();
  if (headTail !== undefined && head.next_cursor != null) {
    aloneCheckpoints.set(rowKey(headTail), head.next_cursor);
  }
  const alone = (disjoint: boolean) => ({
    data: { pages: [head], pageParams: [first] },
    meta: { merged: false, checkpoints: aloneCheckpoints },
    disjoint,
    overlapPageIndex: -1,
    headKeys,
  });
  if (head.next_cursor == null) return alone(false);
  const overlap = findOverlap(data.pages, headKeys, rowKey);
  if (!overlap) return alone(true);
  const page = data.pages[overlap.pageIndex];
  if (!page) return alone(true);
  const prevMeta = data.pages[0] ? headMeta.get(data.pages[0]) : undefined;
  const rest = page.items.slice(overlap.rowIndex + 1);
  // Rows left on page m: go on where page m did. None: from `head`'s last row, which may be
  // past page m's (a cursor from page m would read rows twice).
  const next = rest.length > 0 ? page.next_cursor : head.next_cursor;
  const mergedItems = [...head.items, ...rest];
  const mergedPage0: P = { ...head, items: mergedItems, next_cursor: next };
  const tailPages = data.pages.slice(overlap.pageIndex + 1);
  const nextPages = [mergedPage0, ...tailPages];
  const lastPage = tailPages.at(-1) ?? mergedPage0;
  return {
    data: {
      pages: nextPages,
      pageParams: [first, ...data.pageParams.slice(overlap.pageIndex + 1)],
    },
    meta: {
      merged: rest.length > 0,
      checkpoints: collectCheckpoints(data.pages, overlap.pageIndex, headTail, head.next_cursor, prevMeta?.checkpoints, mergedItems, rowKey),
      revisit: preserveRevisit(prevMeta?.revisit, lastPage, rowKey),
      pending: carryPending(prevMeta?.pending, data.pages, overlap.pageIndex, mergedPage0, nextPages, rowKey),
    },
    disjoint: false,
    overlapPageIndex: overlap.pageIndex,
    headKeys,
  };
}

/**
 * The loaded pages with the first page read again (`head`), older pages kept as loaded. Pages
 * hold rows in core's order and `rowKey` names a row, so `head` replaces the rows from the top
 * down to the last loaded row it also has (a row there it doesn't have has left the list); the
 * rows after that one stay, with the pages after them. A `head` with nothing after it is the
 * whole list; one sharing no row with the loaded pages can't be joined to them (more new rows
 * than a page), so the list starts again from it. When `keep` is given, merged pages are also
 * pruned with `prunePages` so rows that aged out of a moving window leave the cache.
 */
export function withHead<P extends ListPage>(
  data: ListData<P>,
  head: P,
  rowKey: (row: NoInfer<P>["items"][number]) => string,
  keep?: (row: NoInfer<P>["items"][number]) => boolean,
): ListData<P> {
  const { data: merged } = mergeHead(data, head, rowKey);
  return keep ? prunePages(merged, keep) : merged;
}

type BoundaryPlan<P extends ListPage> =
  | { kind: "none" }
  | { kind: "prune" }
  | {
      kind: "revalidate";
      prefixPages: P[];
      prefixParams: (string | undefined)[];
      tailPages: P[];
      tailParams: (string | undefined)[];
      cursor: string;
      prefixMeta: HeadMeta;
      authoritative?: boolean;
      resyncGen?: number;
    };

function findFirstPruned<P extends ListPage>(
  pages: readonly (P | undefined)[],
  keep: (row: P["items"][number]) => boolean,
): PagePos | null {
  for (let j = 0; j < pages.length; j++) {
    const page = pages[j];
    if (!page) continue;
    const rowIndex = page.items.findIndex((row) => !keep(row));
    if (rowIndex !== -1) return { pageIndex: j, rowIndex };
  }
  return null;
}

function planPage0Boundary<P extends ListPage>(
  merged: ListData<P>,
  page: P,
  firstDrop: number,
  meta: HeadMeta,
  headLength: number,
  rowKey: (row: P["items"][number]) => string,
): BoundaryPlan<P> {
  for (let c = firstDrop - 1; c >= 0; c--) {
    const cursor = meta.checkpoints.get(rowKey(page.items[c]));
    if (cursor === undefined) continue;
    const prefixItems = page.items.slice(0, c + 1);
    const tailPage0: P = { ...page, items: page.items.slice(c + 1), next_cursor: page.next_cursor };
    return {
      kind: "revalidate",
      prefixPages: [{ ...page, items: prefixItems, next_cursor: cursor }],
      prefixParams: [merged.pageParams[0]],
      tailPages: [tailPage0, ...merged.pages.slice(1)],
      tailParams: [cursor, ...merged.pageParams.slice(1)],
      cursor,
      prefixMeta: {
        merged: prefixItems.length > headLength,
        checkpoints: pickCheckpoints(meta.checkpoints, prefixItems, rowKey),
      },
      authoritative: meta.pending !== undefined ? true : undefined,
      resyncGen: meta.pending?.resyncGen,
    };
  }
  return { kind: "prune" };
}

function planTailRevisit<P extends ListPage>(
  merged: ListData<P>,
  meta: HeadMeta,
  rowKey: (row: P["items"][number]) => string,
  watchTail: boolean,
): BoundaryPlan<P> {
  const lastPage = merged.pages.at(-1);
  if (!lastPage || lastPage.next_cursor != null) return { kind: "none" };
  const prefixMeta: HeadMeta = { merged: meta.merged, checkpoints: new Map(meta.checkpoints) };
  const lastItem = lastPage.items.at(-1);
  if (meta.revisit && lastItem !== undefined && rowKey(lastItem) === meta.revisit.afterKey) {
    return {
      kind: "revalidate",
      prefixPages: merged.pages,
      prefixParams: merged.pageParams,
      tailPages: [],
      tailParams: [],
      cursor: meta.revisit.cursor,
      prefixMeta,
    };
  }
  const tailCursor = merged.pages.length > 1 ? merged.pageParams.at(-1) : undefined;
  if (watchTail && tailCursor !== undefined) {
    return {
      kind: "revalidate",
      prefixPages: merged.pages.slice(0, -1),
      prefixParams: merged.pageParams.slice(0, -1),
      tailPages: merged.pages.slice(-1),
      tailParams: merged.pageParams.slice(-1),
      cursor: tailCursor,
      prefixMeta,
    };
  }
  return { kind: "none" };
}

function planPendingContinuation<P extends ListPage>(
  merged: ListData<P>,
  meta: HeadMeta,
  rowKey: (row: P["items"][number]) => string,
): BoundaryPlan<P> | null {
  const split = findPendingSplit(meta.pending, merged.pages, rowKey);
  if (split === -1 || !meta.pending) return null;
  return {
    kind: "revalidate",
    prefixPages: merged.pages.slice(0, split + 1),
    prefixParams: merged.pageParams.slice(0, split + 1),
    tailPages: merged.pages.slice(split + 1),
    tailParams: merged.pageParams.slice(split + 1),
    cursor: meta.pending.cursor,
    prefixMeta: { merged: meta.merged, checkpoints: new Map(meta.checkpoints) },
    authoritative: meta.pending.authoritative,
    resyncGen: meta.pending.resyncGen,
  };
}

function planBoundary<P extends ListPage>(
  merged: ListData<P>,
  meta: HeadMeta,
  headLength: number,
  rowKey: (row: P["items"][number]) => string,
  keep: (row: P["items"][number]) => boolean,
  watchTail: boolean,
): BoundaryPlan<P> {
  const pruned = findFirstPruned(merged.pages, keep);
  const pendingPlan = planPendingContinuation(merged, meta, rowKey);
  if (!pruned) return pendingPlan ?? planTailRevisit(merged, meta, rowKey, watchTail);
  // Pruning inside or past the provisional tail must resume from the earlier pending gap rather
  // than jumping past it and dropping the pending authoritative cursor.
  const pendingSplit = findPendingSplit(meta.pending, merged.pages, rowKey);
  if (pendingPlan && pendingSplit !== -1 && pruned.pageIndex > pendingSplit) return pendingPlan;
  if (pruned.pageIndex === 0) {
    const first = merged.pages[0];
    return first ? planPage0Boundary(merged, first, pruned.rowIndex, meta, headLength, rowKey) : { kind: "prune" };
  }
  const cursor = merged.pageParams[pruned.pageIndex];
  if (cursor === undefined) return { kind: "prune" };
  return {
    kind: "revalidate",
    prefixPages: merged.pages.slice(0, pruned.pageIndex),
    prefixParams: merged.pageParams.slice(0, pruned.pageIndex),
    tailPages: merged.pages.slice(pruned.pageIndex),
    tailParams: merged.pageParams.slice(pruned.pageIndex),
    cursor,
    prefixMeta: { merged: meta.merged, checkpoints: new Map(meta.checkpoints) },
    authoritative: meta.pending !== undefined ? true : undefined,
    resyncGen: meta.pending?.resyncGen,
  };
}

function buildPrunedCommit<P extends ListPage>(
  merged: ListData<P>,
  meta: HeadMeta,
  headLength: number,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
): { data: ListData<P>; meta: HeadMeta | undefined } {
  const pruned = prunePages(merged, retain);
  const firstItems = pruned.pages[0]?.items ?? [];
  if (firstItems.length === 0) return { data: pruned, meta: undefined };
  return {
    data: pruned,
    meta: { merged: firstItems.length > headLength, checkpoints: pickCheckpoints(meta.checkpoints, firstItems, rowKey) },
  };
}

function findLastValid<P extends ListPage>(
  pages: readonly P[],
  retain: (row: P["items"][number]) => boolean,
): PagePos | null {
  for (let p = pages.length - 1; p >= 0; p--) {
    const page = pages[p];
    if (!page) continue;
    for (let i = page.items.length - 1; i >= 0; i--) {
      if (retain(page.items[i])) return { pageIndex: p, rowIndex: i };
    }
  }
  return null;
}

function isAtOrPast(pos: PagePos, target: PagePos): boolean {
  return pos.pageIndex > target.pageIndex || (pos.pageIndex === target.pageIndex && pos.rowIndex >= target.rowIndex);
}

function trySpliceBoundaryTail<P extends ListPage>(
  boundary: P,
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>,
  overlap: PagePos | null,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
): { page: P; afterPages: P[]; afterParams: (string | undefined)[] } | null {
  if (!overlap || plan.tailPages.at(-1)?.next_cursor == null) return null;
  const matched = plan.tailPages[overlap.pageIndex];
  const boundaryLast = boundary.items.at(-1);
  if (!matched || boundaryLast === undefined) return null;
  if (rowKey(boundaryLast) !== rowKey(matched.items[overlap.rowIndex])) return null;
  const rest = matched.items.slice(overlap.rowIndex + 1);
  const afterPages = plan.tailPages.slice(overlap.pageIndex + 1);
  if (rest.length === 0 && afterPages.length === 0) return null;
  if (!rest.every(retain) || !afterPages.every((p) => p.items.every(retain))) return null;
  return {
    page: { ...boundary, items: [...boundary.items, ...rest], next_cursor: matched.next_cursor },
    afterPages,
    afterParams: plan.tailParams.slice(overlap.pageIndex + 1),
  };
}

function finishEmptyBoundary<P extends ListPage>(
  pages: P[],
  pageParams: (string | undefined)[],
  cursor: string,
  nextCursor: string | null,
  prefixMeta: HeadMeta,
  rowKey: (row: P["items"][number]) => string,
): { data: ListData<P>; meta: HeadMeta } {
  const last = pages.at(-1);
  if (last) pages[pages.length - 1] = { ...last, next_cursor: nextCursor };
  const tailItem = pages.at(-1)?.items.at(-1);
  const revisit = nextCursor == null && tailItem !== undefined ? { cursor, afterKey: rowKey(tailItem) } : undefined;
  return { data: { pages, pageParams }, meta: { ...prefixMeta, revisit } };
}

function applyBoundaryStep<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  cursor: string;
  rawBoundary: P;
  rawKeys: ReadonlySet<string>;
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>;
  lastValid: PagePos | null;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { done: { data: ListData<P>; meta: HeadMeta } } | { nextCursor: string } {
  const { pages, pageParams, cursor, rawBoundary, rawKeys, plan, lastValid, retain, rowKey } = args;
  const boundaryItems = rawBoundary.items.filter(retain);
  const clipped = boundaryItems.length < rawBoundary.items.length;
  const boundary: P = clipped ? { ...rawBoundary, items: boundaryItems, next_cursor: null } : rawBoundary;
  if (boundary.items.length === 0) {
    return { done: finishEmptyBoundary(pages, pageParams, cursor, boundary.next_cursor ?? null, plan.prefixMeta, rowKey) };
  }
  const prev = pages.at(-1);
  if (prev && prev.next_cursor !== cursor) pages[pages.length - 1] = { ...prev, next_cursor: cursor };
  pages.push(boundary);
  pageParams.push(cursor);
  const nextCursor = boundary.next_cursor;
  if (clipped || nextCursor == null || !lastValid) {
    return { done: { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined } } };
  }
  const overlap = findOverlap(plan.tailPages, rawKeys, rowKey);
  if (overlap && isAtOrPast(overlap, lastValid)) {
    return { done: { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined } } };
  }
  const spliced = plan.authoritative ? null : trySpliceBoundaryTail(boundary, plan, overlap, retain, rowKey);
  if (spliced) {
    pages[pages.length - 1] = spliced.page;
    pages.push(...spliced.afterPages);
    pageParams.push(...spliced.afterParams);
    return { done: { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined } } };
  }
  return { nextCursor };
}

function collectRemainingValid<P extends ListPage>(
  tailPages: readonly P[],
  seenKeys: ReadonlySet<string>,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
): { items: P["items"]; lastPageIntact: boolean } {
  const items = tailPages.flatMap((p) => p.items.filter((row) => retain(row) && !seenKeys.has(rowKey(row))));
  const last = tailPages.at(-1);
  const lastPageIntact = last !== undefined && last.items.length > 0 && last.items.every(retain);
  return { items, lastPageIntact };
}

function appendCappedTail<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  resumeCursor: string;
  seenKeys: ReadonlySet<string>;
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { data: ListData<P>; meta: HeadMeta } {
  const { pages, pageParams, resumeCursor, seenKeys, plan, retain, rowKey } = args;
  const lastFetched = pages.at(-1);
  const lastTailPage = plan.tailPages.at(-1);
  const afterItem = lastFetched?.items.at(-1);
  if (!lastTailPage || afterItem === undefined) {
    return { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined, pending: undefined } };
  }
  const { items, lastPageIntact } = collectRemainingValid(plan.tailPages, seenKeys, retain, rowKey);
  if (items.length === 0) {
    return { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined, pending: undefined } };
  }
  const tailNext = lastPageIntact ? (lastTailPage.next_cursor ?? null) : null;
  pages.push({ ...lastTailPage, items, next_cursor: tailNext });
  pageParams.push(resumeCursor);
  return {
    data: { pages, pageParams },
    meta: {
      ...plan.prefixMeta,
      revisit: undefined,
      pending: {
        cursor: resumeCursor,
        afterKey: rowKey(afterItem),
        authoritative: plan.authoritative,
        resyncGen: plan.resyncGen,
      },
    },
  };
}

function collectPagesKeys<P extends ListPage>(
  pages: readonly P[],
  rowKey: (row: P["items"][number]) => string,
): Set<string> {
  const seen = new Set<string>();
  for (const page of pages) {
    for (const item of page.items) seen.add(rowKey(item));
  }
  return seen;
}

async function walkBoundedCursors<P extends ListPage, R>(args: {
  startCursor: string;
  initialSeen: Iterable<string | undefined>;
  initialRowKeys: Iterable<string>;
  maxSteps: number;
  fetchCursor: (cursor: string) => Promise<P>;
  superseded: () => boolean;
  rowKey: (row: P["items"][number]) => string;
  onPage: (cursor: string, raw: P, rawKeys: ReadonlySet<string>, step: number) => { done: R } | { nextCursor: string };
  onCapped: (resumeCursor: string, seenRowKeys: ReadonlySet<string>) => R;
}): Promise<R | null> {
  const seenCursors = new Set<string | undefined>(args.initialSeen);
  const seenRowKeys = new Set<string>(args.initialRowKeys);
  let cursor = args.startCursor;
  for (let step = 0; step < args.maxSteps; step++) {
    seenCursors.add(cursor);
    const raw = await args.fetchCursor(cursor);
    if (args.superseded()) return null;
    if (raw.next_cursor != null && seenCursors.has(raw.next_cursor)) {
      throw new Error(DUPLICATE_CURSOR_ERROR);
    }
    const rawKeys = collectUniqueRowKeys(raw.items, args.rowKey, seenRowKeys);
    const outcome = args.onPage(cursor, raw, rawKeys, step);
    if ("done" in outcome) return outcome.done;
    for (const key of rawKeys) seenRowKeys.add(key);
    cursor = outcome.nextCursor;
  }
  return args.onCapped(cursor, seenRowKeys);
}

async function revalidateBoundary<P extends ListPage>(
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>,
  fetchCursor: (cursor: string) => Promise<P>,
  superseded: () => boolean,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
  maxSteps = MAX_BOUNDARY_PAGES,
): Promise<{ data: ListData<P>; meta: HeadMeta } | null> {
  const pages = [...plan.prefixPages];
  const pageParams = [...plan.prefixParams];
  const lastValid = findLastValid(plan.tailPages, retain);
  return walkBoundedCursors({
    startCursor: plan.cursor,
    initialSeen: plan.prefixParams,
    initialRowKeys: collectPagesKeys(plan.prefixPages, rowKey),
    maxSteps,
    fetchCursor,
    superseded,
    rowKey,
    onPage: (cursor, rawBoundary, rawKeys) =>
      applyBoundaryStep({ pages, pageParams, cursor, rawBoundary, rawKeys, plan, lastValid, retain, rowKey }),
    onCapped: (resumeCursor, seenKeys) =>
      appendCappedTail({ pages, pageParams, resumeCursor, seenKeys, plan, retain, rowKey }),
  });
}

type HeadBridgeResult<P extends ListPage> =
  | { kind: "done"; data: ListData<P>; meta: HeadMeta }
  | { kind: "bridged"; data: ListData<P>; meta: HeadMeta; stepsUsed: number };

function joinBridgeOverlap<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  cursor: string;
  bridge: P;
  oldData: ListData<P>;
  overlap: PagePos;
  headMetaBase: HeadMeta;
  rowKey: (row: P["items"][number]) => string;
}): { data: ListData<P>; meta: HeadMeta } {
  const { pages, pageParams, cursor, bridge, oldData, overlap, headMetaBase, rowKey } = args;
  const matched = oldData.pages[overlap.pageIndex];
  const rest = matched ? matched.items.slice(overlap.rowIndex + 1) : [];
  const nextCursor = rest.length > 0 ? matched?.next_cursor : bridge.next_cursor;
  const mergedBridge: P = { ...bridge, items: [...bridge.items, ...rest], next_cursor: nextCursor };
  const tailPages = oldData.pages.slice(overlap.pageIndex + 1);
  const tailParams = oldData.pageParams.slice(overlap.pageIndex + 1);
  const nextPages = [...pages, mergedBridge, ...tailPages];
  const nextParams = [...pageParams, cursor, ...tailParams];
  const prevMeta = oldData.pages[0] ? headMeta.get(oldData.pages[0]) : undefined;
  const lastPage = tailPages.at(-1) ?? mergedBridge;
  return {
    data: { pages: nextPages, pageParams: nextParams },
    meta: {
      merged: false,
      checkpoints: new Map(headMetaBase.checkpoints),
      revisit: preserveRevisit(prevMeta?.revisit, lastPage, rowKey),
      pending: carryPending(prevMeta?.pending, oldData.pages, overlap.pageIndex, mergedBridge, nextPages, rowKey),
    },
  };
}

function applyBridgeStep<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  cursor: string;
  raw: P;
  rawKeys: ReadonlySet<string>;
  oldData: ListData<P>;
  headMetaBase: HeadMeta;
  step: number;
  lastValid: PagePos | null;
  unverifiedAfter: number;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { done: HeadBridgeResult<P> } | { nextCursor: string } {
  const { pages, pageParams, cursor, raw, rawKeys, oldData, headMetaBase, step, lastValid, unverifiedAfter, retain, rowKey } = args;
  const kept = raw.items.filter(retain);
  const clipped = kept.length < raw.items.length;
  const bridge: P = clipped ? { ...raw, items: kept, next_cursor: null } : raw;
  if (bridge.items.length === 0) {
    return { done: { kind: "done", ...finishEmptyBoundary(pages, pageParams, cursor, bridge.next_cursor ?? null, headMetaBase, rowKey) } };
  }
  if (bridge.next_cursor == null) {
    return { done: { kind: "done", data: { pages: [...pages, bridge], pageParams: [...pageParams, cursor] }, meta: headMetaBase } };
  }
  const overlap = findOverlap(oldData.pages, rawKeys, rowKey);
  if (overlap) {
    if (unverifiedAfter !== -1 && overlap.pageIndex > unverifiedAfter) {
      if (lastValid && isAtOrPast(overlap, lastValid)) {
        return { done: { kind: "done", data: { pages: [...pages, bridge], pageParams: [...pageParams, cursor] }, meta: headMetaBase } };
      }
      pages.push(bridge);
      pageParams.push(cursor);
      return { nextCursor: bridge.next_cursor };
    }
    return {
      done: { kind: "bridged", ...joinBridgeOverlap({ pages, pageParams, cursor, bridge, oldData, overlap, headMetaBase, rowKey }), stepsUsed: step + 1 },
    };
  }
  pages.push(bridge);
  pageParams.push(cursor);
  return { nextCursor: bridge.next_cursor };
}

interface RefreshEnv<P extends ListPage> {
  oldData: ListData<P>;
  head: P;
  tailTracked: boolean;
  resyncGen?: number;
  fetchCursor: (cursor: string) => Promise<P>;
  superseded: () => boolean;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}

/**
 * Bridges a disjoint fresh head page to still-valid cached pages in bounded steps (<= MAX_BOUNDARY_PAGES),
 * preserving existing loaded rows and pending burst continuations instead of discarding history on an ordinary burst.
 */
async function bridgeHeadGap<P extends ListPage>(
  env: RefreshEnv<P>,
  headMetaBase: HeadMeta,
  headKeys: ReadonlySet<string>,
  unverifiedAfter = -1,
): Promise<HeadBridgeResult<P> | null> {
  const { oldData, head, fetchCursor, superseded, retain, rowKey } = env;
  const headItems = head.items.filter(retain);
  if (headItems.length < head.items.length) {
    return { kind: "done", data: { pages: [{ ...head, items: headItems, next_cursor: null }], pageParams: [oldData.pageParams[0]] }, meta: { merged: false, checkpoints: new Map() } };
  }
  const lastValid = findLastValid(oldData.pages, retain);
  if (head.next_cursor == null || !lastValid) {
    return { kind: "done", data: { pages: [head], pageParams: [oldData.pageParams[0]] }, meta: headMetaBase };
  }
  const pages: P[] = [head];
  const pageParams: (string | undefined)[] = [oldData.pageParams[0]];
  const prevMeta = oldData.pages[0] ? headMeta.get(oldData.pages[0]) : undefined;
  return walkBoundedCursors({
    startCursor: head.next_cursor,
    initialSeen: [undefined],
    initialRowKeys: headKeys,
    maxSteps: MAX_BOUNDARY_PAGES,
    fetchCursor,
    superseded,
    rowKey,
    onPage: (cursor, raw, rawKeys, step) =>
      applyBridgeStep({ pages, pageParams, cursor, raw, rawKeys, oldData, headMetaBase, step, lastValid, unverifiedAfter, retain, rowKey }),
    onCapped: (resumeCursor, seenKeys) => {
      const cappedPlan: Extract<BoundaryPlan<P>, { kind: "revalidate" }> = {
        kind: "revalidate",
        prefixPages: pages,
        prefixParams: pageParams,
        tailPages: oldData.pages,
        tailParams: oldData.pageParams,
        cursor: resumeCursor,
        prefixMeta: headMetaBase,
        authoritative: prevMeta?.pending !== undefined ? true : undefined,
        resyncGen: prevMeta?.pending?.resyncGen ?? env.resyncGen,
      };
      return { kind: "done", ...appendCappedTail({ pages, pageParams, resumeCursor, seenKeys, plan: cappedPlan, retain, rowKey }) };
    },
  });
}

function makeHeadOnlyMeta<P extends ListPage>(head: P, rowKey: (row: P["items"][number]) => string): HeadMeta {
  const checkpoints = new Map<string, string>();
  const tail = head.items.at(-1);
  if (tail !== undefined && head.next_cursor != null) checkpoints.set(rowKey(tail), head.next_cursor);
  return { merged: false, checkpoints };
}

async function executeAuthoritativeResync<P extends ListPage>(
  env: RefreshEnv<P>,
): Promise<{ data: ListData<P>; meta: HeadMeta } | null> {
  const { oldData, head, fetchCursor, superseded, retain, rowKey } = env;
  const headKeys = collectUniqueRowKeys(head.items, rowKey);
  const headItems = head.items.filter(retain);
  const clipped = headItems.length < head.items.length;
  const cleanHead: P = clipped ? { ...head, items: headItems, next_cursor: null } : head;
  const headMetaBase = makeHeadOnlyMeta(cleanHead, rowKey);
  const lastValid = findLastValid(oldData.pages, retain);
  if (clipped || cleanHead.next_cursor == null || !lastValid) {
    return { data: { pages: [cleanHead], pageParams: [oldData.pageParams[0]] }, meta: headMetaBase };
  }
  const overlap = findOverlap(oldData.pages, headKeys, rowKey);
  if (overlap && isAtOrPast(overlap, lastValid)) {
    return { data: { pages: [cleanHead], pageParams: [oldData.pageParams[0]] }, meta: headMetaBase };
  }
  const plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }> = {
    kind: "revalidate",
    prefixPages: [cleanHead],
    prefixParams: [oldData.pageParams[0]],
    tailPages: oldData.pages,
    tailParams: oldData.pageParams,
    cursor: cleanHead.next_cursor,
    prefixMeta: headMetaBase,
    authoritative: true,
    resyncGen: env.resyncGen,
  };
  return revalidateBoundary(plan, fetchCursor, superseded, retain, rowKey, MAX_BOUNDARY_PAGES);
}

export type RefreshMode = "head" | "resync";

export interface ResolvedRefresh<P extends ListPage> {
  data: ListData<P>;
  meta: HeadMeta | undefined;
  trackTail: boolean;
  clearedResync: boolean;
}

async function resolveResyncContinuation<P extends ListPage>(
  env: RefreshEnv<P>,
  prevSplit: number,
  hadPruned: boolean,
): Promise<ResolvedRefresh<P> | null> {
  const initial = mergeHead(env.oldData, env.head, env.rowKey);
  let merged = initial.data;
  let meta = initial.meta;
  let remainingSteps = MAX_BOUNDARY_PAGES;
  if (initial.disjoint) {
    const bridged = await bridgeHeadGap(env, initial.meta, initial.headKeys, prevSplit);
    if (!bridged) return null;
    if (bridged.kind === "done") {
      return {
        data: bridged.data,
        meta: bridged.meta,
        trackTail: hadPruned || env.tailTracked,
        clearedResync: bridged.meta.pending === undefined,
      };
    }
    merged = bridged.data;
    meta = bridged.meta;
    remainingSteps = MAX_BOUNDARY_PAGES - bridged.stepsUsed;
  } else if (env.head.next_cursor != null && prevSplit !== -1 && initial.overlapPageIndex > prevSplit) {
    const res = await executeAuthoritativeResync(env);
    if (!res) return null;
    return {
      data: res.data,
      meta: res.meta,
      trackTail: hadPruned || env.tailTracked,
      clearedResync: res.meta.pending === undefined,
    };
  }
  const resolved = await resolvePlannedBoundary(env, merged, meta, remainingSteps);
  if (!resolved) return null;
  return {
    ...resolved,
    trackTail: resolved.trackTail || hadPruned || env.tailTracked,
    clearedResync: resolved.meta?.pending === undefined,
  };
}

async function resolveResyncRefresh<P extends ListPage>(
  env: Omit<RefreshEnv<P>, "retain"> & { retain: ((row: P["items"][number]) => boolean) | undefined },
): Promise<ResolvedRefresh<P> | null> {
  const effectiveRetain = env.retain ?? (() => true);
  const fullEnv: RefreshEnv<P> = { ...env, retain: effectiveRetain };
  const hadPruned = findFirstPruned(env.oldData.pages, effectiveRetain) !== null;
  const prevPending = env.oldData.pages[0] ? headMeta.get(env.oldData.pages[0])?.pending : undefined;
  const prevSplit = prevPending ? findPendingSplit(prevPending, env.oldData.pages, env.rowKey) : -1;
  if (prevPending?.authoritative && prevPending.resyncGen !== undefined && prevPending.resyncGen === env.resyncGen && prevSplit !== -1) {
    return resolveResyncContinuation(fullEnv, prevSplit, hadPruned);
  }
  const res = await executeAuthoritativeResync(fullEnv);
  if (!res) return null;
  return {
    data: res.data,
    meta: res.meta,
    trackTail: hadPruned || env.tailTracked,
    clearedResync: res.meta.pending === undefined,
  };
}

async function resolvePlannedBoundary<P extends ListPage>(
  env: RefreshEnv<P>,
  merged: ListData<P>,
  meta: HeadMeta,
  remainingSteps: number,
): Promise<ResolvedRefresh<P> | null> {
  const { head, tailTracked, fetchCursor, superseded, retain, rowKey } = env;
  const plan = planBoundary(merged, meta, head.items.length, rowKey, retain, tailTracked);
  if (plan.kind === "none") return { data: merged, meta, trackTail: false, clearedResync: false };
  if (plan.kind === "prune") {
    const pruned = buildPrunedCommit(merged, meta, head.items.length, retain, rowKey);
    return { data: pruned.data, meta: pruned.meta, trackTail: false, clearedResync: false };
  }
  const revalidated = await revalidateBoundary(plan, fetchCursor, superseded, retain, rowKey, remainingSteps);
  if (!revalidated) return null;
  return { data: revalidated.data, meta: revalidated.meta, trackTail: true, clearedResync: false };
}

export async function resolveBoundedRefresh<P extends ListPage>(
  args: Omit<RefreshEnv<P>, "retain"> & { mode: RefreshMode; retain: ((row: P["items"][number]) => boolean) | undefined },
): Promise<ResolvedRefresh<P> | null> {
  if (args.mode === "resync") return resolveResyncRefresh(args);
  const initial = mergeHead(args.oldData, args.head, args.rowKey);
  if (!args.retain) return { data: initial.data, meta: undefined, trackTail: false, clearedResync: false };
  const env: RefreshEnv<P> = { ...args, retain: args.retain };
  let merged = initial.data;
  let meta = initial.meta;
  let remainingSteps = MAX_BOUNDARY_PAGES;
  if (initial.disjoint) {
    const bridged = await bridgeHeadGap(env, initial.meta, initial.headKeys);
    if (!bridged) return null;
    if (bridged.kind === "done") {
      return { data: bridged.data, meta: bridged.meta, trackTail: args.tailTracked, clearedResync: false };
    }
    merged = bridged.data;
    meta = bridged.meta;
    remainingSteps = MAX_BOUNDARY_PAGES - bridged.stepsUsed;
  }
  return resolvePlannedBoundary(env, merged, meta, remainingSteps);
}

export function assertDistinctOlderPage<P extends ListPage>(
  page: P,
  pageParam: string,
  seenCursors: ReadonlySet<string>,
  seenRowKeys: ReadonlySet<string>,
  rowKey: (row: P["items"][number]) => string,
): Set<string> {
  if (page.next_cursor != null && (page.next_cursor === pageParam || seenCursors.has(page.next_cursor))) {
    throw new Error(DUPLICATE_CURSOR_ERROR);
  }
  return collectUniqueRowKeys(page.items, rowKey, seenRowKeys);
}

export function assertDistinctPaginationPage<P extends ListPage>(
  page: P,
  pageParam: string,
  existing: ListData<P> | undefined,
  rowKey: (row: P["items"][number]) => string,
): void {
  const seenCursors = new Set<string>();
  const seenRowKeys = new Set<string>();
  if (existing) {
    for (const param of existing.pageParams) {
      if (param !== undefined) seenCursors.add(param);
    }
    for (const existingPage of existing.pages) {
      for (const item of existingPage.items) seenRowKeys.add(rowKey(item));
    }
  }
  assertDistinctOlderPage(page, pageParam, seenCursors, seenRowKeys, rowKey);
}
