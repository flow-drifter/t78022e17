// Pure page merging, window pruning, boundary revalidation, gap bridging, and duplicate-page guards
// for `usePagedList` (kept separate from React / TanStack QueryClient lifecycle orchestration).
import {
  buildPageLookup,
  carryVerifiedKeys,
  collectCheckpoints,
  collectPagesKeys,
  collectUniqueRowKeys,
  commitContinuationIndex,
  deeperPos,
  findFirstPruned,
  findLastValid,
  findOverlapIndexed,
  isAtOrPast,
  pickCheckpoints,
  prunePages,
  sliceRemainingTail,
  walkBoundedCursors,
  type ListData,
  type ListPage,
  type PageKeyIndex,
  type PageLookup,
  type PagePos,
} from "./paged-index";

export {
  assertDistinctOlderPage,
  assertDistinctPaginationPage,
  collectUniqueRowKeys,
  DUPLICATE_CURSOR_ERROR,
  prunePages,
  type ListData,
  type ListPage,
} from "./paged-index";

/**
 * Per-committed-`pages[0]` metadata used only by bounded (`keep`-enabled) paged lists:
 * - `merged`: page 0 holds merged rows beyond a single server page, so refreshes continue using
 *   head-merge semantics even when pruning leaves one page.
 * - `checkpoints`: server `next_cursor` checkpoints absorbed into page 0 (`rowKey -> cursor`) so
 *   pruning inside page 0 can revalidate from the nearest preceding server cursor.
 * - `revisit`: cursor to revisit on subsequent refreshes after an empty boundary read dropped the
 *   boundary page, so late records arriving below the last retained row remain reachable.
 * - `pending`: cursor where a capped boundary reread paused before provisional preserved tail
 *   pages, so subsequent refreshes advance through large late bursts without dropping history.
 * - `keyIndex` / `verifiedKeys`: incremental key lookup and verified-prefix set carried only while
 *   `pending` is active so multi-pass continuations stay linear instead of rescanning every page.
 */
export interface HeadMeta {
  merged: boolean;
  checkpoints: Map<string, string>;
  revisit?: { cursor: string; afterKey: string };
  pending?: { cursor: string; afterKey: string; authoritative?: boolean; resyncGen?: number; splitIndex?: number };
  keyIndex?: PageKeyIndex;
  verifiedKeys?: Set<string>;
  finalize?: (committedPages: readonly ListPage[]) => void;
}

const headMeta = new WeakMap<object, HeadMeta>();

export function rememberHeadMeta(page: ListPage, meta: HeadMeta): void {
  headMeta.set(page, meta);
}

/** Finalizes deferred continuation indexes against post-structural-sharing cached pages and stores `meta`. */
export function commitHeadMeta(committedPages: readonly ListPage[], meta: HeadMeta): void {
  const first = committedPages[0];
  if (!first) return;
  if (meta.finalize) {
    const run = meta.finalize;
    meta.finalize = undefined;
    run(committedPages);
  }
  headMeta.set(first, meta);
}

export function forgetHeadMeta(page: unknown): boolean {
  return page !== null && typeof page === "object" && headMeta.delete(page);
}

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

function preserveRevisit<P extends ListPage>(
  prevRevisit: HeadMeta["revisit"],
  lastPage: P,
  rowKey: (row: P["items"][number]) => string,
): HeadMeta["revisit"] {
  if (!prevRevisit || lastPage.next_cursor != null) return undefined;
  const lastItem = lastPage.items.at(-1);
  return lastItem !== undefined && rowKey(lastItem) === prevRevisit.afterKey ? prevRevisit : undefined;
}

function matchesPendingAt<P extends ListPage>(
  pending: NonNullable<HeadMeta["pending"]>,
  pages: readonly P[],
  idx: number,
  rowKey: (row: P["items"][number]) => string,
): boolean {
  if (idx < 0 || idx >= pages.length - 1) return false;
  const page = pages[idx];
  const tail = page?.items.at(-1);
  return tail !== undefined && page?.next_cursor === pending.cursor && rowKey(tail) === pending.afterKey;
}

function findPendingSplit<P extends ListPage>(
  pending: HeadMeta["pending"],
  pages: readonly P[],
  rowKey: (row: P["items"][number]) => string,
): number {
  if (!pending) return -1;
  if (pending.splitIndex !== undefined && matchesPendingAt(pending, pages, pending.splitIndex, rowKey)) {
    return pending.splitIndex;
  }
  for (let i = 0; i < pages.length - 1; i++) {
    if (matchesPendingAt(pending, pages, i, rowKey)) return i;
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
  prependedPages = 0,
): HeadMeta["pending"] {
  if (!prevPending) return undefined;
  const oldSplit = findPendingSplit(prevPending, oldPages, rowKey);
  if (oldSplit < overlapPageIndex) return undefined;
  const shifted = prependedPages + oldSplit - overlapPageIndex;
  if (matchesPendingAt(prevPending, nextPages, shifted, rowKey)) {
    return prevPending.splitIndex === shifted ? prevPending : { ...prevPending, splitIndex: shifted };
  }
  if (overlapPageIndex !== oldSplit) return undefined;
  if (mergedPage.next_cursor == null || nextPages.at(-1) === mergedPage) return undefined;
  const tail = mergedPage.items.at(-1);
  if (tail === undefined) return undefined;
  return {
    cursor: mergedPage.next_cursor,
    afterKey: rowKey(tail),
    authoritative: prevPending.authoritative,
    resyncGen: prevPending.resyncGen,
    splitIndex: prependedPages,
  };
}

function mergeHead<P extends ListPage>(
  data: ListData<P>,
  head: P,
  rowKey: (row: P["items"][number]) => string,
): { data: ListData<P>; meta: HeadMeta; disjoint: boolean; overlapPageIndex: number; headKeys: Map<string, number> } {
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
  const prevMeta = data.pages[0] ? headMeta.get(data.pages[0]) : undefined;
  const lookup = buildPageLookup(data.pages, rowKey, prevMeta?.keyIndex);
  const overlap = findOverlapIndexed(headKeys.keys(), lookup);
  if (!overlap) return alone(true);
  const page = data.pages[overlap.pageIndex];
  if (!page) return alone(true);
  const rest = page.items.slice(overlap.rowIndex + 1);
  // Rows left on page m: go on where page m did. None: from `head`'s last row, which may be
  // past page m's (a cursor from page m would read rows twice).
  const next = rest.length > 0 ? page.next_cursor : head.next_cursor;
  const mergedItems = [...head.items, ...rest];
  const mergedPage0: P = { ...head, items: mergedItems, next_cursor: next };
  const tailPages = data.pages.slice(overlap.pageIndex + 1);
  const nextPages = [mergedPage0, ...tailPages];
  const lastPage = tailPages.at(-1) ?? mergedPage0;
  const carriedPending = carryPending(prevMeta?.pending, data.pages, overlap.pageIndex, mergedPage0, nextPages, rowKey);
  const verifiedKeys = carriedPending
    ? carryVerifiedKeys(prevMeta?.verifiedKeys, overlap, page, rest, headKeys, rowKey)
    : undefined;
  return {
    data: {
      pages: nextPages,
      pageParams: [first, ...data.pageParams.slice(overlap.pageIndex + 1)],
    },
    meta: {
      merged: rest.length > 0,
      checkpoints: collectCheckpoints({
        pages: data.pages,
        absorbedThrough: overlap.pageIndex,
        headTail,
        headNextCursor: head.next_cursor,
        prevCheckpoints: prevMeta?.checkpoints,
        mergedItems,
        knownKeys: rest.length === 0 ? headKeys : undefined,
        rowKey,
      }),
      revisit: preserveRevisit(prevMeta?.revisit, lastPage, rowKey),
      pending: carriedPending,
      keyIndex: carriedPending ? prevMeta?.keyIndex : undefined,
      verifiedKeys,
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
      keyIndex?: PageKeyIndex;
      initialTailLookup?: PageLookup;
      verifiedKeys?: Set<string>;
      initialOverlap?: PagePos | null;
      tailMayPrune?: boolean;
    };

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
  tailMayPrune: boolean,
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
    keyIndex: meta.keyIndex,
    verifiedKeys: meta.verifiedKeys,
    tailMayPrune,
  };
}

function planBoundary<P extends ListPage>(
  merged: ListData<P>,
  meta: HeadMeta,
  headLength: number,
  rowKey: (row: P["items"][number]) => string,
  keep: (row: P["items"][number]) => boolean,
  watchTail: boolean,
  skipPruneCheck = false,
): BoundaryPlan<P> {
  const pruned = skipPruneCheck ? null : findFirstPruned(merged.pages, keep);
  const pendingPlan = planPendingContinuation(merged, meta, rowKey, pruned !== null);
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
    keyIndex: meta.keyIndex,
    tailMayPrune: true,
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
  rawKeys: ReadonlyMap<string, number>;
  tailLookup: PageLookup;
  onOverlap: (pos: PagePos) => void;
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>;
  lastValid: PagePos | null;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { done: { data: ListData<P>; meta: HeadMeta } } | { nextCursor: string } {
  const { pages, pageParams, cursor, rawBoundary, rawKeys, tailLookup, onOverlap, plan, lastValid, retain, rowKey } = args;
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
  const overlap = findOverlapIndexed(rawKeys.keys(), tailLookup);
  if (overlap) onOverlap(overlap);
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

function appendCappedTail<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  resumeCursor: string;
  prefixKeys: Set<string>;
  stepKeys: ReadonlySet<string>;
  stepPages: readonly { page: P; keys: ReadonlyMap<string, number> }[];
  maxOverlap: PagePos | null;
  tailLookup: PageLookup;
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { data: ListData<P>; meta: HeadMeta } {
  const { pages, pageParams, resumeCursor, prefixKeys, stepKeys, stepPages, maxOverlap, tailLookup, plan, retain, rowKey } = args;
  const splitIndex = pages.length - 1;
  const stepStart = pages.length - stepPages.length;
  const remainingStart = pages.length;
  const lastFetched = pages.at(-1);
  const lastTailPage = plan.tailPages.at(-1);
  const afterItem = lastFetched?.items.at(-1);
  if (!lastTailPage || afterItem === undefined) {
    return { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined, pending: undefined } };
  }
  const hasSeenKey = (k: string) => prefixKeys.has(k) || stepKeys.has(k);
  const tailMayPrune = plan.tailMayPrune ?? findFirstPruned(plan.tailPages, retain) !== null;
  const remaining = sliceRemainingTail({
    tailPages: plan.tailPages,
    tailParams: plan.tailParams,
    resumeCursor,
    maxOverlap,
    authoritative: plan.authoritative === true,
    hasSeenKey,
    tailMayPrune,
    retain,
    rowKey,
  });
  if (remaining.pages.length === 0) {
    return { data: { pages, pageParams }, meta: { ...plan.prefixMeta, revisit: undefined, pending: undefined } };
  }
  pages.push(...remaining.pages);
  pageParams.push(...remaining.params);
  const meta: HeadMeta = {
    ...plan.prefixMeta,
    revisit: undefined,
    pending: {
      cursor: resumeCursor,
      afterKey: rowKey(afterItem),
      authoritative: plan.authoritative,
      resyncGen: plan.resyncGen,
      splitIndex,
    },
  };
  meta.finalize = (committedPages) => {
    for (const k of stepKeys) prefixKeys.add(k);
    meta.verifiedKeys = prefixKeys;
    meta.keyIndex = commitContinuationIndex({
      baseIndex: plan.keyIndex,
      tailLookup,
      stepStart,
      remainingStart,
      stepPages,
      syntheticOffsets: remaining.syntheticOffsets,
      committedPages,
      rowKey,
    });
  };
  return { data: { pages, pageParams }, meta };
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
  const tailLookup = plan.initialTailLookup ?? buildPageLookup(plan.tailPages, rowKey, plan.keyIndex);
  const prefixKeys = plan.verifiedKeys ?? collectPagesKeys(plan.prefixPages, rowKey);
  let maxOverlap: PagePos | null = plan.initialOverlap ?? null;
  return walkBoundedCursors({
    startCursor: plan.cursor,
    initialSeen: plan.prefixParams,
    prefixKeys,
    maxSteps,
    fetchCursor,
    superseded,
    rowKey,
    onPage: (cursor, rawBoundary, rawKeys) =>
      applyBoundaryStep({
        pages,
        pageParams,
        cursor,
        rawBoundary,
        rawKeys,
        tailLookup,
        onOverlap: (pos) => {
          maxOverlap = deeperPos(maxOverlap, pos);
        },
        plan,
        lastValid,
        retain,
        rowKey,
      }),
    onCapped: (resumeCursor, stepKeys, stepPages) =>
      appendCappedTail({
        pages,
        pageParams,
        resumeCursor,
        prefixKeys,
        stepKeys,
        stepPages,
        maxOverlap,
        tailLookup,
        plan,
        retain,
        rowKey,
      }),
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
  const carriedPending = carryPending(prevMeta?.pending, oldData.pages, overlap.pageIndex, mergedBridge, nextPages, rowKey, pages.length);
  return {
    data: { pages: nextPages, pageParams: nextParams },
    meta: {
      merged: false,
      checkpoints: new Map(headMetaBase.checkpoints),
      revisit: preserveRevisit(prevMeta?.revisit, lastPage, rowKey),
      pending: carriedPending,
      keyIndex: carriedPending ? prevMeta?.keyIndex : undefined,
    },
  };
}

function applyBridgeStep<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  cursor: string;
  raw: P;
  rawKeys: ReadonlyMap<string, number>;
  oldData: ListData<P>;
  oldLookup: PageLookup;
  onOverlap: (pos: PagePos) => void;
  headMetaBase: HeadMeta;
  step: number;
  lastValid: PagePos | null;
  unverifiedAfter: number;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { done: HeadBridgeResult<P> } | { nextCursor: string } {
  const { pages, pageParams, cursor, raw, rawKeys, oldData, oldLookup, onOverlap, headMetaBase, step, lastValid, unverifiedAfter, retain, rowKey } = args;
  const kept = raw.items.filter(retain);
  const clipped = kept.length < raw.items.length;
  const bridge: P = clipped ? { ...raw, items: kept, next_cursor: null } : raw;
  if (bridge.items.length === 0) {
    return { done: { kind: "done", ...finishEmptyBoundary(pages, pageParams, cursor, bridge.next_cursor ?? null, headMetaBase, rowKey) } };
  }
  if (bridge.next_cursor == null) {
    return { done: { kind: "done", data: { pages: [...pages, bridge], pageParams: [...pageParams, cursor] }, meta: headMetaBase } };
  }
  const overlap = findOverlapIndexed(rawKeys.keys(), oldLookup);
  if (overlap) {
    onOverlap(overlap);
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
  hasRetain?: boolean;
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
  headKeys: ReadonlyMap<string, number>,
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
  const oldLookup = buildPageLookup(oldData.pages, rowKey, prevMeta?.keyIndex);
  const prefixKeys = new Set<string>(headKeys.keys());
  let maxOverlap: PagePos | null = null;
  return walkBoundedCursors({
    startCursor: head.next_cursor,
    initialSeen: [undefined],
    prefixKeys,
    maxSteps: MAX_BOUNDARY_PAGES,
    fetchCursor,
    superseded,
    rowKey,
    onPage: (cursor, raw, rawKeys, step) =>
      applyBridgeStep({
        pages,
        pageParams,
        cursor,
        raw,
        rawKeys,
        oldData,
        oldLookup,
        onOverlap: (pos) => {
          maxOverlap = deeperPos(maxOverlap, pos);
        },
        headMetaBase,
        step,
        lastValid,
        unverifiedAfter,
        retain,
        rowKey,
      }),
    onCapped: (resumeCursor, stepKeys, stepPages) => {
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
        keyIndex: prevMeta?.keyIndex,
        tailMayPrune: env.hasRetain === false ? false : undefined,
      };
      return {
        kind: "done",
        ...appendCappedTail({
          pages,
          pageParams,
          resumeCursor,
          prefixKeys,
          stepKeys,
          stepPages,
          maxOverlap,
          tailLookup: oldLookup,
          plan: cappedPlan,
          retain,
          rowKey,
        }),
      };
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
  tailMayPrune: boolean,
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
  const prevMeta = oldData.pages[0] ? headMeta.get(oldData.pages[0]) : undefined;
  const oldLookup = buildPageLookup(oldData.pages, rowKey, prevMeta?.keyIndex);
  const overlap = findOverlapIndexed(headKeys.keys(), oldLookup);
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
    keyIndex: prevMeta?.keyIndex,
    initialTailLookup: oldLookup,
    verifiedKeys: new Set<string>(headKeys.keys()),
    initialOverlap: overlap,
    tailMayPrune,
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
    const res = await executeAuthoritativeResync(env, hadPruned);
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
  const hasRetain = env.retain !== undefined;
  const effectiveRetain = env.retain ?? (() => true);
  const fullEnv: RefreshEnv<P> = { ...env, retain: effectiveRetain, hasRetain };
  const hadPruned = hasRetain && findFirstPruned(env.oldData.pages, effectiveRetain) !== null;
  const prevPending = env.oldData.pages[0] ? headMeta.get(env.oldData.pages[0])?.pending : undefined;
  const prevSplit = prevPending ? findPendingSplit(prevPending, env.oldData.pages, env.rowKey) : -1;
  if (prevPending?.authoritative && prevPending.resyncGen !== undefined && prevPending.resyncGen === env.resyncGen && prevSplit !== -1) {
    return resolveResyncContinuation(fullEnv, prevSplit, hadPruned);
  }
  const res = await executeAuthoritativeResync(fullEnv, hadPruned);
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
  const { head, tailTracked, fetchCursor, superseded, retain, rowKey, hasRetain } = env;
  const plan = planBoundary(merged, meta, head.items.length, rowKey, retain, tailTracked, hasRetain === false);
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
  const env: RefreshEnv<P> = { ...args, retain: args.retain, hasRetain: true };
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
