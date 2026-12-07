// Head metadata lifecycle, zero-copy merged views, pending-split tracking, and boundary planning
// for `usePagedList` (kept separate from async walk execution in `paged-merge.ts`).
import {
  appendRemainingTail,
  classifyPageRetain,
  collectPagesKeys,
  commitContinuationIndex,
  compactCleanPages,
  findFirstPrunedRange,
  findLastValidRange,
  makeVerifiedView,
  pickCheckpoints,
  pruneKeyIndex,
  prunePages,
  type KeySetLookup,
  type ListData,
  type ListPage,
  type PageKeyIndex,
  type PageLookup,
  type PagePos,
  type RetainCleanCache,
  type VerifiedKeysDelta,
} from "./paged-index";

import { getMonotonicCutoff } from "./paged-retain";

/** Caps follow-up revisit rounds when observable head mutations continue across passes. */
export const MAX_REVISIT_ROUNDS = 2;

export interface PendingContinuation {
  cursor: string;
  afterKey: string;
  authoritative?: boolean;
  resyncGen?: number;
  splitIndex?: number;
  /** Deepest already-scanned key predating an observable change during this authoritative resync. */
  revisitThroughKey?: string;
  /** Stop boundary for an active bounded revisit round (`>= 1`). */
  revisitTargetKey?: string;
  /** Current bounded revisit round (0 = initial sweep, capped at `MAX_REVISIT_ROUNDS`). */
  revisitRound?: number;
  /** Starts the next pass fresh from `head` to revisit `[head .. revisitTargetKey]`. */
  restartRevisit?: boolean;
}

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
 * - `keyIndex` / `verifiedKeys` / `retainCache`: bounded continuation caches kept ONLY while
 *   `pending` is active and compacted to live committed pages on every commit.
 */
export interface HeadMeta {
  merged: boolean;
  checkpoints: Map<string, string>;
  revisit?: { cursor: string; afterKey: string };
  pending?: PendingContinuation;
  keyIndex?: PageKeyIndex;
  verifiedKeys?: Set<string>;
  verifiedDelta?: VerifiedKeysDelta;
  retainCache?: RetainCleanCache;
  finalize?: (committedPages: readonly ListPage[]) => void;
}

const headMeta = new WeakMap<object, HeadMeta>();

export function getHeadMeta(page: unknown): HeadMeta | undefined {
  return page !== null && typeof page === "object" ? headMeta.get(page) : undefined;
}

export function rememberHeadMeta(page: ListPage, meta: HeadMeta): void {
  headMeta.set(page, meta);
}

/** Finalizes deferred continuation indexes against post-structural-sharing cached pages and enforces live bounds. */
export function commitHeadMeta(committedPages: readonly ListPage[], meta: HeadMeta): void {
  const first = committedPages[0];
  if (!first) return;
  if (meta.finalize) {
    const run = meta.finalize;
    meta.finalize = undefined;
    run(committedPages);
  }
  meta.verifiedDelta = undefined;
  if (!meta.pending) {
    meta.keyIndex = undefined;
    meta.verifiedKeys = undefined;
    meta.retainCache = undefined;
  } else {
    if (meta.keyIndex) pruneKeyIndex(meta.keyIndex, committedPages);
    if (meta.retainCache) compactCleanPages(meta.retainCache, committedPages);
  }
  headMeta.set(first, meta);
}

/** Drops auxiliary continuation lookup caches when a query becomes inactive while keeping compact recovery metadata. */
export function stripEphemeralHeadMeta(page: unknown): void {
  const meta = getHeadMeta(page);
  if (!meta) return;
  meta.keyIndex = undefined;
  meta.verifiedKeys = undefined;
  meta.verifiedDelta = undefined;
  meta.retainCache = undefined;
  meta.finalize = undefined;
}

export function forgetHeadMeta(page: unknown): boolean {
  return page !== null && typeof page === "object" && headMeta.delete(page);
}

export function hasPreservedHeadMeta(first: unknown): boolean {
  const meta = getHeadMeta(first);
  return meta !== undefined && (meta.merged || meta.revisit !== undefined || meta.pending !== undefined);
}

export function hasPendingAuthoritativeGap(first: unknown): boolean {
  return getHeadMeta(first)?.pending?.authoritative === true;
}

/** Zero-copy view over `[headPage, ...sourcePages[sourceStart + 1 ..]]` to avoid full-list slicing on continuations. */
export interface MergedView<P extends ListPage> {
  headPage: P;
  headParam: string | undefined;
  sourcePages: readonly P[];
  sourceParams: readonly (string | undefined)[];
  sourceStart: number;
  length: number;
}

export function viewFromData<P extends ListPage>(data: ListData<P>): MergedView<P> {
  const headPage = data.pages[0] ?? ({ items: [], next_cursor: null } as unknown as P);
  return {
    headPage,
    headParam: data.pageParams[0],
    sourcePages: data.pages,
    sourceParams: data.pageParams,
    sourceStart: 0,
    length: data.pages.length,
  };
}

export function viewPageAt<P extends ListPage>(view: MergedView<P>, idx: number): P | undefined {
  if (idx < 0 || idx >= view.length) return undefined;
  return idx === 0 ? view.headPage : view.sourcePages[view.sourceStart + idx];
}

export function materializeView<P extends ListPage>(view: MergedView<P>): ListData<P> {
  const pages: P[] = [view.headPage];
  const pageParams: (string | undefined)[] = [view.headParam];
  for (let i = 1; i < view.length; i++) {
    const p = view.sourcePages[view.sourceStart + i];
    if (!p) continue;
    pages.push(p);
    pageParams.push(view.sourceParams[view.sourceStart + i]);
  }
  return { pages, pageParams };
}

export function findFirstPrunedView<P extends ListPage>(
  view: MergedView<P>,
  start: number,
  end: number,
  keep: (row: P["items"][number]) => boolean,
  cleanPages?: ReadonlySet<ListPage>,
): PagePos | null {
  if (start === 0 && end > 0) {
    const head = view.headPage;
    const cls = classifyPageRetain(head, keep, cleanPages);
    if (cls === "all_dropped") return { pageIndex: 0, rowIndex: 0 };
    if (cls === "mixed") {
      const rowIndex = head.items.findIndex((row) => !keep(row));
      if (rowIndex !== -1) return { pageIndex: 0, rowIndex };
    }
  }
  const srcFrom = view.sourceStart + Math.max(1, start);
  const srcTo = view.sourceStart + Math.min(view.length, end);
  const found = findFirstPrunedRange(view.sourcePages, srcFrom, srcTo, keep, cleanPages);
  return found ? { pageIndex: found.pageIndex - view.sourceStart, rowIndex: found.rowIndex } : null;
}

export function preserveRevisit<P extends ListPage>(
  prevRevisit: HeadMeta["revisit"],
  lastPage: P,
  rowKey: (row: P["items"][number]) => string,
): HeadMeta["revisit"] {
  if (!prevRevisit || lastPage.next_cursor != null) return undefined;
  const lastItem = lastPage.items.at(-1);
  return lastItem !== undefined && rowKey(lastItem) === prevRevisit.afterKey ? prevRevisit : undefined;
}

function matchesPendingPage<P extends ListPage>(
  pending: NonNullable<HeadMeta["pending"]>,
  page: P | undefined,
  rowKey: (row: P["items"][number]) => string,
): boolean {
  const tail = page?.items.at(-1);
  return tail !== undefined && page?.next_cursor === pending.cursor && rowKey(tail) === pending.afterKey;
}

export function findPendingSplit<P extends ListPage>(
  pending: HeadMeta["pending"],
  pages: readonly P[],
  rowKey: (row: P["items"][number]) => string,
): number {
  if (!pending) return -1;
  const hint = pending.splitIndex;
  if (hint !== undefined && hint >= 0 && hint < pages.length - 1 && matchesPendingPage(pending, pages[hint], rowKey)) {
    return hint;
  }
  for (let i = 0; i < pages.length - 1; i++) {
    if (matchesPendingPage(pending, pages[i], rowKey)) return i;
  }
  return -1;
}

function findPendingSplitView<P extends ListPage>(
  pending: HeadMeta["pending"],
  view: MergedView<P>,
  rowKey: (row: P["items"][number]) => string,
): number {
  if (!pending) return -1;
  const hint = pending.splitIndex;
  if (hint !== undefined && hint >= 0 && hint < view.length - 1 && matchesPendingPage(pending, viewPageAt(view, hint), rowKey)) {
    return hint;
  }
  for (let i = 0; i < view.length - 1; i++) {
    if (matchesPendingPage(pending, viewPageAt(view, i), rowKey)) return i;
  }
  return -1;
}

function revisitMetaFields(
  prevPending: PendingContinuation,
  revisitThroughKey: string | undefined,
): Partial<PendingContinuation> {
  return {
    ...(revisitThroughKey !== undefined ? { revisitThroughKey } : {}),
    ...(prevPending.revisitTargetKey !== undefined ? { revisitTargetKey: prevPending.revisitTargetKey } : {}),
    ...(prevPending.revisitRound !== undefined ? { revisitRound: prevPending.revisitRound } : {}),
  };
}

export function carryPendingRange<P extends ListPage>(args: {
  prevPending: HeadMeta["pending"];
  oldPages: readonly P[];
  overlapPageIndex: number;
  mergedPage: P;
  nextLength: number;
  nextPageAt: (idx: number) => P | undefined;
  rowKey: (row: P["items"][number]) => string;
  prependedPages?: number;
  headChanged?: boolean;
}): { pending: HeadMeta["pending"]; oldSplit: number } {
  const { prevPending, oldPages, overlapPageIndex, mergedPage, nextLength, nextPageAt, rowKey, prependedPages = 0, headChanged = false } = args;
  if (!prevPending) return { pending: undefined, oldSplit: -1 };
  const oldSplit = findPendingSplit(prevPending, oldPages, rowKey);
  if (oldSplit < overlapPageIndex) return { pending: undefined, oldSplit };
  const revisitThroughKey =
    headChanged && prevPending.authoritative ? prevPending.afterKey : prevPending.revisitThroughKey;
  const revisitFields = revisitMetaFields(prevPending, revisitThroughKey);
  const shifted = prependedPages + oldSplit - overlapPageIndex;
  if (shifted < nextLength - 1 && matchesPendingPage(prevPending, nextPageAt(shifted), rowKey)) {
    const unchanged = prevPending.splitIndex === shifted && revisitThroughKey === prevPending.revisitThroughKey && !prevPending.restartRevisit;
    const pending: PendingContinuation = unchanged
      ? prevPending
      : {
          cursor: prevPending.cursor,
          afterKey: prevPending.afterKey,
          authoritative: prevPending.authoritative,
          resyncGen: prevPending.resyncGen,
          splitIndex: shifted,
          ...revisitFields,
        };
    return { pending, oldSplit };
  }
  if (overlapPageIndex !== oldSplit || mergedPage.next_cursor == null || nextPageAt(nextLength - 1) === mergedPage) {
    return { pending: undefined, oldSplit };
  }
  const tail = mergedPage.items.at(-1);
  if (tail === undefined) return { pending: undefined, oldSplit };
  return {
    pending: {
      cursor: mergedPage.next_cursor,
      afterKey: rowKey(tail),
      authoritative: prevPending.authoritative,
      resyncGen: prevPending.resyncGen,
      splitIndex: prependedPages,
      ...revisitFields,
    },
    oldSplit,
  };
}

export type BoundaryPlan<P extends ListPage> =
  | { kind: "none" }
  | { kind: "prune" }
  | {
      kind: "revalidate";
      prefixSource: readonly P[];
      prefixParamSource: readonly (string | undefined)[];
      prefixStart: number;
      prefixEnd: number;
      headOverride?: P;
      headParamOverride?: string;
      tailSource: readonly P[];
      tailParamSource: readonly (string | undefined)[];
      tailStart: number;
      tailEnd: number;
      cursor: string;
      prefixMeta: HeadMeta;
      authoritative?: boolean;
      resyncGen?: number;
      revisitThroughKey?: string;
      revisitTargetKey?: string;
      revisitRound?: number;
      keyIndex?: PageKeyIndex;
      initialTailLookup?: PageLookup;
      verifiedKeys?: Set<string>;
      verifiedDelta?: VerifiedKeysDelta;
      retainCache?: RetainCleanCache;
      initialOverlap?: PagePos | null;
      tailMayPrune?: boolean;
    };

function planPage0Boundary<P extends ListPage>(
  view: MergedView<P>,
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
    const restPages = view.sourcePages.slice(view.sourceStart + 1);
    const restParams = view.sourceParams.slice(view.sourceStart + 1);
    const prefixPage: P = { ...page, items: prefixItems, next_cursor: cursor };
    return {
      kind: "revalidate",
      prefixSource: [prefixPage],
      prefixParamSource: [view.headParam],
      prefixStart: 0,
      prefixEnd: 1,
      tailSource: [tailPage0, ...restPages],
      tailParamSource: [cursor, ...restParams],
      tailStart: 0,
      tailEnd: 1 + restPages.length,
      cursor,
      prefixMeta: {
        merged: prefixItems.length > headLength,
        checkpoints: pickCheckpoints(meta.checkpoints, prefixItems, rowKey),
      },
      authoritative: meta.pending !== undefined ? true : undefined,
      resyncGen: meta.pending?.resyncGen,
      revisitThroughKey: meta.pending?.revisitThroughKey,
      revisitTargetKey: meta.pending?.revisitTargetKey,
      revisitRound: meta.pending?.revisitRound,
      tailMayPrune: true,
    };
  }
  return { kind: "prune" };
}

function planTailRevisit<P extends ListPage>(
  view: MergedView<P>,
  meta: HeadMeta,
  rowKey: (row: P["items"][number]) => string,
  watchTail: boolean,
): BoundaryPlan<P> {
  const lastPage = viewPageAt(view, view.length - 1);
  if (!lastPage || lastPage.next_cursor != null) return { kind: "none" };
  const prefixMeta: HeadMeta = { merged: meta.merged, checkpoints: new Map(meta.checkpoints) };
  const lastItem = lastPage.items.at(-1);
  if (meta.revisit && lastItem !== undefined && rowKey(lastItem) === meta.revisit.afterKey) {
    return {
      kind: "revalidate",
      prefixSource: view.sourcePages,
      prefixParamSource: view.sourceParams,
      prefixStart: view.sourceStart,
      prefixEnd: view.sourceStart + view.length,
      headOverride: view.headPage,
      headParamOverride: view.headParam,
      tailSource: view.sourcePages,
      tailParamSource: view.sourceParams,
      tailStart: view.sourcePages.length,
      tailEnd: view.sourcePages.length,
      cursor: meta.revisit.cursor,
      prefixMeta,
    };
  }
  const tailCursor = view.length > 1 ? (viewPageAt(view, view.length - 2)?.next_cursor ?? undefined) : undefined;
  if (watchTail && tailCursor !== undefined) {
    return {
      kind: "revalidate",
      prefixSource: view.sourcePages,
      prefixParamSource: view.sourceParams,
      prefixStart: view.sourceStart,
      prefixEnd: view.sourceStart + view.length - 1,
      headOverride: view.headPage,
      headParamOverride: view.headParam,
      tailSource: view.sourcePages,
      tailParamSource: view.sourceParams,
      tailStart: view.sourceStart + view.length - 1,
      tailEnd: view.sourceStart + view.length,
      cursor: tailCursor,
      prefixMeta,
    };
  }
  return { kind: "none" };
}

function buildPendingPlan<P extends ListPage>(
  view: MergedView<P>,
  split: number,
  meta: HeadMeta,
  pending: NonNullable<HeadMeta["pending"]>,
  tailMayPrune: boolean,
): BoundaryPlan<P> {
  const splitEnd = view.sourceStart + split + 1;
  return {
    kind: "revalidate",
    prefixSource: view.sourcePages,
    prefixParamSource: view.sourceParams,
    prefixStart: view.sourceStart,
    prefixEnd: splitEnd,
    headOverride: view.headPage,
    headParamOverride: view.headParam,
    tailSource: view.sourcePages,
    tailParamSource: view.sourceParams,
    tailStart: splitEnd,
    tailEnd: view.sourceStart + view.length,
    cursor: pending.cursor,
    prefixMeta: { merged: meta.merged, checkpoints: new Map(meta.checkpoints) },
    authoritative: pending.authoritative,
    resyncGen: pending.resyncGen,
    revisitThroughKey: pending.revisitThroughKey,
    revisitTargetKey: pending.revisitTargetKey,
    revisitRound: pending.revisitRound,
    keyIndex: meta.keyIndex,
    verifiedKeys: meta.verifiedKeys,
    verifiedDelta: meta.verifiedDelta,
    retainCache: meta.retainCache,
    tailMayPrune,
  };
}

function planPrunedRevalidate<P extends ListPage>(
  view: MergedView<P>,
  pruned: PagePos,
  meta: HeadMeta,
  headLength: number,
  rowKey: (row: P["items"][number]) => string,
): BoundaryPlan<P> {
  if (pruned.pageIndex === 0) {
    return planPage0Boundary(view, view.headPage, pruned.rowIndex, meta, headLength, rowKey);
  }
  const cursor = viewPageAt(view, pruned.pageIndex - 1)?.next_cursor ?? undefined;
  if (cursor === undefined) return { kind: "prune" };
  const cut = view.sourceStart + pruned.pageIndex;
  return {
    kind: "revalidate",
    prefixSource: view.sourcePages,
    prefixParamSource: view.sourceParams,
    prefixStart: view.sourceStart,
    prefixEnd: cut,
    headOverride: view.headPage,
    headParamOverride: view.headParam,
    tailSource: view.sourcePages,
    tailParamSource: view.sourceParams,
    tailStart: cut,
    tailEnd: view.sourceStart + view.length,
    cursor,
    prefixMeta: { merged: meta.merged, checkpoints: new Map(meta.checkpoints) },
    authoritative: meta.pending !== undefined ? true : undefined,
    resyncGen: meta.pending?.resyncGen,
    revisitThroughKey: meta.pending?.revisitThroughKey,
    revisitTargetKey: meta.pending?.revisitTargetKey,
    revisitRound: meta.pending?.revisitRound,
    keyIndex: meta.keyIndex,
    retainCache: meta.retainCache,
    tailMayPrune: true,
  };
}

export function planBoundary<P extends ListPage>(args: {
  view: MergedView<P>;
  meta: HeadMeta;
  headLength: number;
  rowKey: (row: P["items"][number]) => string;
  keep: (row: P["items"][number]) => boolean;
  watchTail: boolean;
  skipPruneCheck: boolean;
  cleanPages?: ReadonlySet<ListPage>;
}): BoundaryPlan<P> {
  const { view, meta, headLength, rowKey, keep, watchTail, skipPruneCheck, cleanPages } = args;
  const pendingSplit = findPendingSplitView(meta.pending, view, rowKey);
  if (pendingSplit !== -1 && meta.pending) {
    // Only a pruned row at or before the pending split can pull revalidation earlier; tail pruning
    // is handled incrementally during capped tail assembly without scanning all tail pages upfront.
    const prefixPruned = skipPruneCheck ? null : findFirstPrunedView(view, 0, pendingSplit + 1, keep, cleanPages);
    if (!prefixPruned) return buildPendingPlan(view, pendingSplit, meta, meta.pending, !skipPruneCheck);
    return planPrunedRevalidate(view, prefixPruned, meta, headLength, rowKey);
  }
  const pruned = skipPruneCheck ? null : findFirstPrunedView(view, 0, view.length, keep, cleanPages);
  if (!pruned) return planTailRevisit(view, meta, rowKey, watchTail);
  return planPrunedRevalidate(view, pruned, meta, headLength, rowKey);
}

export function buildPrunedCommit<P extends ListPage>(
  view: MergedView<P>,
  meta: HeadMeta,
  headLength: number,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
): { data: ListData<P>; meta: HeadMeta | undefined } {
  const pruned = prunePages(materializeView(view), retain);
  const firstItems = pruned.pages[0]?.items ?? [];
  if (firstItems.length === 0) return { data: pruned, meta: undefined };
  return {
    data: pruned,
    meta: { merged: firstItems.length > headLength, checkpoints: pickCheckpoints(meta.checkpoints, firstItems, rowKey) },
  };
}

function filterUnseenTailRows<P extends ListPage>(
  rows: readonly P["items"][number][],
  retain: (row: P["items"][number]) => boolean,
  hasSeenKey: (key: string) => boolean,
  rowKey: (row: P["items"][number]) => string,
): { kept: P["items"]; clipped: boolean } {
  const kept: P["items"] = [];
  let clipped = false;
  for (const row of rows) {
    if (!retain(row)) clipped = true;
    else if (!hasSeenKey(rowKey(row))) kept.push(row);
  }
  return { kept, clipped };
}

function mergeSplicedBoundaryPage<P extends ListPage>(
  boundary: P,
  rest: P["items"],
  restClipped: boolean,
  matchedNextCursor: string | null | undefined,
): P {
  const nextCursor = restClipped ? null : (matchedNextCursor ?? null);
  if (rest.length > 0) return { ...boundary, items: [...boundary.items, ...rest], next_cursor: nextCursor };
  if (boundary.next_cursor !== nextCursor) return { ...boundary, next_cursor: nextCursor };
  return boundary;
}

/**
 * Splices the already-verified tail after an aligned revisit overlap, pruning any tail rows that
 * aged out of the live window in O(1) per clean monotonic page.
 */
export function spliceVerifiedTail<P extends ListPage>(args: {
  boundary: P;
  built: { pages: P[]; pageParams: (string | undefined)[] };
  tailSource: readonly P[];
  tailParamSource: readonly (string | undefined)[];
  tailStart: number;
  tailEnd: number;
  overlap: PagePos;
  hasSeenKey: (key: string) => boolean;
  tailMayPrune: boolean;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
  cleanPages?: ReadonlySet<ListPage>;
}): { data: ListData<P>; syntheticOffsets: number[]; remainingStart: number } | null {
  const { boundary, built, tailSource, tailParamSource, tailStart, tailEnd, overlap, hasSeenKey, tailMayPrune, retain, rowKey, cleanPages } = args;
  const matchedIdx = tailStart + overlap.pageIndex;
  const matched = tailSource[matchedIdx];
  const boundaryLast = boundary.items.at(-1);
  if (!matched || boundaryLast === undefined || rowKey(boundaryLast) !== rowKey(matched.items[overlap.rowIndex])) {
    return null;
  }
  const { kept: rest, clipped: restClipped } = filterUnseenTailRows(
    matched.items.slice(overlap.rowIndex + 1),
    retain,
    hasSeenKey,
    rowKey,
  );
  if (restClipped) {
    const hasLaterValid = findLastValidRange(tailSource, matchedIdx + 1, tailEnd, retain, cleanPages) !== null;
    if (hasLaterValid || (matched.next_cursor != null && !getMonotonicCutoff(retain))) {
      return null;
    }
  }
  const { pages, pageParams } = built;
  const lastIdx = pages.length - 1;
  pages[lastIdx] = mergeSplicedBoundaryPage(boundary, rest, restClipped, matched.next_cursor);
  const remainingStart = pages.length;
  const syntheticOffsets: number[] = [];
  if (!restClipped) {
    const droppedTail = appendRemainingTail({
      outPages: pages,
      outParams: pageParams,
      syntheticOffsets,
      remainingStart,
      tailSource,
      tailParamSource,
      startIdx: matchedIdx + 1,
      tailEnd,
      resumeCursor: undefined,
      tailMayPrune,
      retain,
      cleanPages,
    });
    if (droppedTail && pages.length === remainingStart) {
      const lastPage = pages[lastIdx];
      if (lastPage.next_cursor != null) {
        pages[lastIdx] = { ...lastPage, next_cursor: null };
      }
    }
  }
  return { data: { pages, pageParams }, syntheticOffsets, remainingStart };
}

export function trySpliceBoundaryTail<P extends ListPage>(
  boundary: P,
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>,
  overlap: PagePos | null,
  retain: (row: P["items"][number]) => boolean,
  rowKey: (row: P["items"][number]) => string,
): { page: P; afterPages: P[]; afterParams: (string | undefined)[] } | null {
  const lastTail = plan.tailEnd > plan.tailStart ? plan.tailSource[plan.tailEnd - 1] : undefined;
  if (!overlap || lastTail?.next_cursor == null) return null;
  const matchedIdx = plan.tailStart + overlap.pageIndex;
  const matched = plan.tailSource[matchedIdx];
  const boundaryLast = boundary.items.at(-1);
  if (!matched || boundaryLast === undefined) return null;
  if (rowKey(boundaryLast) !== rowKey(matched.items[overlap.rowIndex])) return null;
  const rest = matched.items.slice(overlap.rowIndex + 1);
  const afterPages = plan.tailSource.slice(matchedIdx + 1, plan.tailEnd);
  if (rest.length === 0 && afterPages.length === 0) return null;
  if (!rest.every(retain) || !afterPages.every((p) => p.items.every(retain))) return null;
  return {
    page: { ...boundary, items: [...boundary.items, ...rest], next_cursor: matched.next_cursor },
    afterPages,
    afterParams: plan.tailParamSource.slice(matchedIdx + 1, plan.tailEnd),
  };
}

export function materializePrefixAndSteps<P extends ListPage>(
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>,
  stepPages: readonly P[],
  stepParams: readonly (string | undefined)[],
): { pages: P[]; pageParams: (string | undefined)[] } {
  const pages: P[] = [];
  const pageParams: (string | undefined)[] = [];
  for (let i = plan.prefixStart; i < plan.prefixEnd; i++) {
    const isHead = i === plan.prefixStart && plan.headOverride !== undefined;
    const p = isHead ? plan.headOverride : plan.prefixSource[i];
    if (!p) continue;
    pages.push(p);
    pageParams.push(isHead ? plan.headParamOverride : plan.prefixParamSource[i]);
  }
  const prev = pages.at(-1);
  const firstStepCursor = stepParams[0];
  if (prev && firstStepCursor !== undefined && prev.next_cursor !== firstStepCursor) {
    pages[pages.length - 1] = { ...prev, next_cursor: firstStepCursor };
  }
  for (let j = 0; j < stepPages.length; j++) {
    const p = stepPages[j];
    if (!p) continue;
    pages.push(p);
    pageParams.push(stepParams[j]);
  }
  return { pages, pageParams };
}

export function finishEmptyBoundary<P extends ListPage>(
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

export function collectPrefixKeysForPlan<P extends ListPage>(
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>,
  rowKey: (row: P["items"][number]) => string,
): { source: VerifiedKeysDelta | Set<string>; view: KeySetLookup } {
  if (plan.verifiedDelta) {
    return { source: plan.verifiedDelta, view: makeVerifiedView(plan.verifiedDelta) };
  }
  if (plan.verifiedKeys) {
    return { source: plan.verifiedKeys, view: plan.verifiedKeys };
  }
  const seen = collectPagesKeys(plan.prefixSource, plan.prefixStart + (plan.headOverride ? 1 : 0), plan.prefixEnd, rowKey);
  if (plan.headOverride) {
    for (const item of plan.headOverride.items) seen.add(rowKey(item));
  }
  return { source: seen, view: seen };
}

export function makeHeadOnlyMeta<P extends ListPage>(head: P, rowKey: (row: P["items"][number]) => string): HeadMeta {
  const checkpoints = new Map<string, string>();
  const tail = head.items.at(-1);
  if (tail !== undefined && head.next_cursor != null) checkpoints.set(rowKey(tail), head.next_cursor);
  return { merged: false, checkpoints };
}

export function finalizeSweepOrStartRevisit<P extends ListPage>(args: {
  data: ListData<P>;
  baseMeta: HeadMeta;
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>;
  tailLookup: PageLookup;
  stepEntries: readonly { page: P; keys: ReadonlyMap<string, number> }[];
  syntheticOffsets: readonly number[];
  remainingStart: number;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
  snap: unknown;
  hasSnapshot: boolean;
}): { data: ListData<P>; meta: HeadMeta } {
  const { data, baseMeta, plan, tailLookup, stepEntries, syntheticOffsets, remainingStart, retain, rowKey, snap, hasSnapshot } = args;
  const round = plan.revisitRound ?? 0;
  const first = data.pages[0];
  const firstLast = first?.items.at(-1);
  const firstCursor = first?.next_cursor;
  if (
    plan.authoritative !== true ||
    plan.revisitThroughKey === undefined ||
    round >= MAX_REVISIT_ROUNDS ||
    first === undefined ||
    firstLast === undefined ||
    firstCursor == null ||
    (data.pages.length <= 1 && !baseMeta.merged)
  ) {
    return { data, meta: { ...baseMeta, pending: undefined } };
  }
  const stepStart = plan.prefixEnd - plan.prefixStart;
  const meta: HeadMeta = {
    ...baseMeta,
    revisit: undefined,
    pending: {
      cursor: firstCursor,
      afterKey: rowKey(firstLast),
      authoritative: true,
      resyncGen: plan.resyncGen,
      splitIndex: 0,
      revisitTargetKey: plan.revisitThroughKey,
      revisitRound: round + 1,
      restartRevisit: true,
    },
  };
  meta.finalize = (committedPages) => {
    meta.keyIndex = commitContinuationIndex({
      baseIndex: plan.keyIndex,
      tailLookup,
      stepStart,
      remainingStart,
      stepPages: stepEntries,
      syntheticOffsets,
      assembledPages: data.pages,
      committedPages,
      rowKey,
    });
    if (plan.tailMayPrune !== false) {
      meta.retainCache = { snap, hasSnapshot, fn: retain, cleanPages: new Set(committedPages) };
    }
  };
  return { data, meta };
}

export function* iterPrefixParams<P extends ListPage>(plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>): Iterable<string | undefined> {
  for (let i = plan.prefixStart; i < plan.prefixEnd; i++) {
    yield i === plan.prefixStart && plan.headOverride !== undefined ? plan.headParamOverride : plan.prefixParamSource[i];
  }
}
