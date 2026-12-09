// Pure page merging, boundary revalidation, gap bridging, and bounded resync resolution
// for `usePagedList` (delegating index structures to `paged-index.ts` and planning to `paged-plan.ts`).
import {
  activeCleanPages,
  applyVerifiedKeysDelta,
  assembleCappedPages,
  buildRangeLookup,
  carryBridgeVerifiedKeys,
  carryVerifiedKeys,
  collectCheckpoints,
  collectUniqueRowKeys,
  commitContinuationIndex,
  deeperPos,
  didHeadChange,
  filterPageWithRetain,
  findKeyPosIndexed,
  findLastValidRange,
  findOverlapIndexed,
  isAtOrPast,
  prunePages,
  walkBoundedCursors,
  type KeySetLookup,
  type ListData,
  type ListPage,
  type PageLookup,
  type PagePos,
  type VerifiedKeysDelta,
} from "./paged-index";
import {
  buildPrunedCommit,
  carryPendingRange,
  collectPrefixKeysForPlan,
  finalizeSweepOrStartRevisit,
  findPendingSplit,
  finishEmptyBoundary,
  getHeadMeta,
  iterPrefixParams,
  makeHeadOnlyMeta,
  materializePrefixAndSteps,
  materializeView,
  planBoundary,
  preserveRevisit,
  spliceVerifiedTail,
  trySpliceBoundaryTail,
  viewFromData,
  viewPageAt,
  type BoundaryPlan,
  type HeadMeta,
  type MergedView,
} from "./paged-plan";

export {
  assertDistinctOlderPage,
  assertDistinctPaginationPage,
  collectRetainedRows,
  collectUniqueRowKeys,
  DUPLICATE_CURSOR_ERROR,
  isKeepAll,
  KEEP_ALL_ROWS,
  prunePages,
  retainFromCutoff,
  sharePagedData,
  type ListData,
  type ListPage,
} from "./paged-index";

export {
  commitHeadMeta,
  forgetHeadMeta,
  hasPendingAuthoritativeGap,
  hasPreservedHeadMeta,
  rememberHeadMeta,
  stripEphemeralHeadMeta,
  type HeadMeta,
} from "./paged-plan";

const MAX_BOUNDARY_PAGES = 8;

function mergeHeadCore<P extends ListPage>(
  data: ListData<P>,
  head: P,
  rowKey: (row: P["items"][number]) => string,
): { view: MergedView<P>; meta: HeadMeta; disjoint: boolean; overlapPageIndex: number; headKeys: Map<string, number> } {
  const headKeys = collectUniqueRowKeys(head.items, rowKey);
  const first = data.pageParams[0];
  const headTail = head.items.at(-1);
  const aloneCheckpoints = new Map<string, string>();
  if (headTail !== undefined && head.next_cursor != null) {
    aloneCheckpoints.set(rowKey(headTail), head.next_cursor);
  }
  const alone = (disjoint: boolean) => ({
    view: { headPage: head, headParam: first, sourcePages: [head], sourceParams: [first], sourceStart: 0, length: 1 },
    meta: { merged: false, checkpoints: aloneCheckpoints },
    disjoint,
    overlapPageIndex: -1,
    headKeys,
  });
  if (head.next_cursor == null) return alone(false);
  const prevMeta = getHeadMeta(data.pages[0]);
  const lookup = buildRangeLookup(data.pages, 0, data.pages.length, rowKey, prevMeta?.keyIndex);
  const overlap = findOverlapIndexed(headKeys.keys(), lookup);
  if (!overlap) return alone(true);
  const page = data.pages[overlap.pageIndex];
  if (!page) return alone(true);
  const rest = page.items.slice(overlap.rowIndex + 1);
  // Rows left on page m: go on where page m did. None: from `head`'s last row, which may be
  // past page m's (a cursor from page m would read rows twice). If `head` still ends at a saved
  // `revisit` boundary on the last page, keep `null` so `planTailRevisit` rechecks that cursor.
  const sameRevisitTail =
    rest.length === 0 &&
    overlap.pageIndex === data.pages.length - 1 &&
    headTail !== undefined &&
    prevMeta?.revisit?.afterKey === rowKey(headTail) &&
    prevMeta.revisit.cursor === head.next_cursor;
  const fallbackNext = sameRevisitTail ? null : head.next_cursor;
  const next = rest.length > 0 ? page.next_cursor : fallbackNext;
  const mergedItems = rest.length > 0 ? [...head.items, ...rest] : head.items;
  const mergedPage0: P = { ...head, items: mergedItems, next_cursor: next };
  const view: MergedView<P> = {
    headPage: mergedPage0,
    headParam: first,
    sourcePages: data.pages,
    sourceParams: data.pageParams,
    sourceStart: overlap.pageIndex,
    length: data.pages.length - overlap.pageIndex,
  };
  const headChanged = didHeadChange(data.pages[0], head, overlap, rowKey, prevMeta?.keyIndex);
  const lastPage = viewPageAt(view, view.length - 1) ?? mergedPage0;
  const { pending: carriedPending } = carryPendingRange({
    prevPending: prevMeta?.pending,
    oldPages: data.pages,
    overlapPageIndex: overlap.pageIndex,
    mergedPage: mergedPage0,
    nextLength: view.length,
    nextPageAt: (i) => viewPageAt(view, i),
    rowKey,
    headChanged,
  });
  const verifiedDelta = carriedPending
    ? carryVerifiedKeys(prevMeta?.verifiedKeys, overlap, page, headKeys, rowKey)
    : undefined;
  return {
    view,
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
      verifiedDelta,
      retainCache: carriedPending ? prevMeta?.retainCache : undefined,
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
  const merged = materializeView(mergeHeadCore(data, head, rowKey).view);
  return keep ? prunePages(merged, keep) : merged;
}

function applyBoundaryStep<P extends ListPage>(args: {
  stepPages: P[];
  stepParams: (string | undefined)[];
  stepEntries: { page: P; keys: ReadonlyMap<string, number> }[];
  stepKeys: ReadonlySet<string>;
  prefixKeyView: KeySetLookup;
  cursor: string;
  rawBoundary: P;
  rawKeys: ReadonlyMap<string, number>;
  tailLookup: PageLookup;
  onOverlap: (pos: PagePos) => void;
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>;
  lastValid: PagePos | null;
  revisitTarget: PagePos | null;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
  snap: unknown;
  hasSnapshot: boolean;
  cleanPages?: ReadonlySet<ListPage>;
}): { done: { data: ListData<P>; meta: HeadMeta } } | { nextCursor: string } {
  const {
    stepPages,
    stepParams,
    stepEntries,
    stepKeys,
    prefixKeyView,
    cursor,
    rawBoundary,
    rawKeys,
    tailLookup,
    onOverlap,
    plan,
    lastValid,
    revisitTarget,
    retain,
    rowKey,
    snap,
    hasSnapshot,
    cleanPages,
  } = args;
  const finish = (data: ListData<P>, baseMeta: HeadMeta, syntheticOffsets: readonly number[] = [], remainingStart = data.pages.length) => ({
    done: finalizeSweepOrStartRevisit({
      data,
      baseMeta,
      plan,
      tailLookup,
      stepEntries,
      syntheticOffsets,
      remainingStart,
      retain,
      rowKey,
      snap,
      hasSnapshot,
    }),
  });
  const filtered = filterPageWithRetain(rawBoundary, retain);
  const clipped = filtered.dropped;
  if (!filtered.page || filtered.page.items.length === 0) {
    const built = materializePrefixAndSteps(plan, stepPages, stepParams);
    const emptyDone = finishEmptyBoundary(built.pages, built.pageParams, cursor, clipped ? null : (rawBoundary.next_cursor ?? null), plan.prefixMeta, rowKey);
    return finish(emptyDone.data, emptyDone.meta);
  }
  const boundary: P = clipped ? { ...filtered.page, next_cursor: null } : filtered.page;
  stepPages.push(boundary);
  stepParams.push(cursor);
  const nextCursor = boundary.next_cursor;
  if (clipped || nextCursor == null || !lastValid) {
    const built = materializePrefixAndSteps(plan, stepPages, stepParams);
    return finish(built, { ...plan.prefixMeta, revisit: undefined });
  }
  const overlap = findOverlapIndexed(rawKeys.keys(), tailLookup);
  if (overlap) onOverlap(overlap);
  if (overlap && isAtOrPast(overlap, lastValid)) {
    const built = materializePrefixAndSteps(plan, stepPages, stepParams);
    return finish(built, { ...plan.prefixMeta, revisit: undefined });
  }
  if (revisitTarget && overlap && isAtOrPast(overlap, revisitTarget)) {
    const built = materializePrefixAndSteps(plan, stepPages, stepParams);
    const hasSeenKey = (k: string) => prefixKeyView.has(k) || stepKeys.has(k) || rawKeys.has(k);
    const verifiedSplice = spliceVerifiedTail({
      boundary,
      built,
      tailSource: plan.tailSource,
      tailParamSource: plan.tailParamSource,
      tailStart: plan.tailStart,
      tailEnd: plan.tailEnd,
      overlap,
      hasSeenKey,
      tailMayPrune: plan.tailMayPrune !== false,
      retain,
      rowKey,
      cleanPages,
    });
    if (verifiedSplice) {
      return finish(
        verifiedSplice.data,
        { ...plan.prefixMeta, revisit: undefined },
        verifiedSplice.syntheticOffsets,
        verifiedSplice.remainingStart,
      );
    }
    return { nextCursor };
  }
  const spliced = plan.authoritative ? null : trySpliceBoundaryTail(boundary, plan, overlap, retain, rowKey);
  if (spliced) {
    const built = materializePrefixAndSteps(plan, stepPages, stepParams);
    built.pages[built.pages.length - 1] = spliced.page;
    built.pages.push(...spliced.afterPages);
    built.pageParams.push(...spliced.afterParams);
    return { done: { data: built, meta: { ...plan.prefixMeta, revisit: undefined } } };
  }
  return { nextCursor };
}

function appendCappedTail<P extends ListPage>(args: {
  stepPagesList: readonly P[];
  stepParamsList: readonly (string | undefined)[];
  resumeCursor: string;
  prefixKeySource: VerifiedKeysDelta | Set<string>;
  prefixKeyView: KeySetLookup;
  stepKeys: ReadonlySet<string>;
  stepEntries: readonly { page: P; keys: ReadonlyMap<string, number> }[];
  maxOverlap: PagePos | null;
  tailLookup: PageLookup;
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
  snap: unknown;
  hasSnapshot: boolean;
  cleanPages?: ReadonlySet<ListPage>;
}): { data: ListData<P>; meta: HeadMeta } {
  const { stepPagesList, stepParamsList, resumeCursor, prefixKeySource, prefixKeyView, stepKeys, stepEntries, maxOverlap, tailLookup, plan, retain, rowKey, snap, hasSnapshot, cleanPages } = args;
  const lastTailPage = plan.tailEnd > plan.tailStart ? plan.tailSource[plan.tailEnd - 1] : undefined;
  const prefixCount = plan.prefixEnd - plan.prefixStart;
  const stepStart = prefixCount;
  const remainingStart = prefixCount + stepPagesList.length;
  const splitIndex = remainingStart - 1;
  const lastPrefix = prefixCount === 1 && plan.headOverride ? plan.headOverride : plan.prefixSource[plan.prefixEnd - 1];
  const lastFetched = stepPagesList.at(-1) ?? (prefixCount > 0 ? lastPrefix : undefined);
  const afterItem = lastFetched?.items.at(-1);
  if (!lastTailPage || afterItem === undefined) {
    const built = materializePrefixAndSteps(plan, stepPagesList, stepParamsList);
    return { data: built, meta: { ...plan.prefixMeta, revisit: undefined, pending: undefined } };
  }
  const hasSeenKey = (k: string) => prefixKeyView.has(k) || stepKeys.has(k);
  const assembled = assembleCappedPages({
    prefixSource: plan.prefixSource,
    prefixParamSource: plan.prefixParamSource,
    prefixStart: plan.prefixStart,
    prefixEnd: plan.prefixEnd,
    headOverride: plan.headOverride,
    headParamOverride: plan.headParamOverride,
    stepPages: stepPagesList,
    stepParams: stepParamsList,
    tailSource: plan.tailSource,
    tailParamSource: plan.tailParamSource,
    tailStart: plan.tailStart,
    tailEnd: plan.tailEnd,
    resumeCursor,
    maxOverlap,
    authoritative: plan.authoritative === true,
    hasSeenKey,
    tailMayPrune: plan.tailMayPrune ?? true,
    retain,
    rowKey,
    cleanPages,
  });
  if (assembled.remainingCount === 0) {
    return finalizeSweepOrStartRevisit({
      data: { pages: assembled.pages, pageParams: assembled.pageParams },
      baseMeta: { ...plan.prefixMeta, revisit: undefined },
      plan,
      tailLookup,
      stepEntries,
      syntheticOffsets: assembled.syntheticOffsets,
      remainingStart,
      retain,
      rowKey,
      snap,
      hasSnapshot,
    });
  }
  const meta: HeadMeta = {
    ...plan.prefixMeta,
    revisit: undefined,
    pending: {
      cursor: resumeCursor,
      afterKey: rowKey(afterItem),
      authoritative: plan.authoritative,
      resyncGen: plan.resyncGen,
      splitIndex,
      ...(plan.revisitThroughKey !== undefined ? { revisitThroughKey: plan.revisitThroughKey } : {}),
      ...(plan.revisitTargetKey !== undefined ? { revisitTargetKey: plan.revisitTargetKey } : {}),
      ...(plan.revisitRound !== undefined ? { revisitRound: plan.revisitRound } : {}),
    },
  };
  meta.finalize = (committedPages) => {
    meta.verifiedKeys = applyVerifiedKeysDelta(prefixKeySource, stepKeys);
    meta.keyIndex = commitContinuationIndex({
      baseIndex: plan.keyIndex,
      tailLookup,
      stepStart,
      remainingStart,
      stepPages: stepEntries,
      syntheticOffsets: assembled.syntheticOffsets,
      assembledPages: assembled.pages,
      committedPages,
      rowKey,
    });
    if (plan.tailMayPrune !== false) {
      meta.retainCache = { snap, hasSnapshot, fn: retain, cleanPages: new Set(committedPages) };
    }
  };
  return { data: { pages: assembled.pages, pageParams: assembled.pageParams }, meta };
}

async function revalidateBoundary<P extends ListPage>(args: {
  plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }>;
  fetchCursor: (cursor: string) => Promise<P>;
  superseded: () => boolean;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
  snap: unknown;
  hasSnapshot: boolean;
  cleanPages?: ReadonlySet<ListPage>;
  maxSteps?: number;
}): Promise<{ data: ListData<P>; meta: HeadMeta } | null> {
  const { plan, fetchCursor, superseded, retain, rowKey, snap, hasSnapshot, cleanPages, maxSteps = MAX_BOUNDARY_PAGES } = args;
  const stepPagesList: P[] = [];
  const stepParamsList: (string | undefined)[] = [];
  const lastValid = findLastValidRange(plan.tailSource, plan.tailStart, plan.tailEnd, retain, cleanPages);
  const tailLookup = plan.initialTailLookup ?? buildRangeLookup(plan.tailSource, plan.tailStart, plan.tailEnd, rowKey, plan.keyIndex);
  const rawRevisitTarget = plan.revisitTargetKey !== undefined ? findKeyPosIndexed(plan.revisitTargetKey, tailLookup) : null;
  const revisitTarget = rawRevisitTarget && lastValid && !isAtOrPast(rawRevisitTarget, lastValid) ? rawRevisitTarget : null;
  const { source: prefixKeySource, view: prefixKeyView } = collectPrefixKeysForPlan(plan, rowKey);
  let maxOverlap: PagePos | null = plan.initialOverlap ?? null;
  const trackedSteps: { page: P; keys: ReadonlyMap<string, number> }[] = [];
  const trackedKeys = new Set<string>();
  return walkBoundedCursors({
    startCursor: plan.cursor,
    initialSeen: iterPrefixParams(plan),
    prefixKeys: prefixKeyView,
    maxSteps,
    fetchCursor,
    superseded,
    rowKey,
    onPage: (cursor, rawBoundary, rawKeys) => {
      const outcome = applyBoundaryStep({
        stepPages: stepPagesList,
        stepParams: stepParamsList,
        stepEntries: trackedSteps,
        stepKeys: trackedKeys,
        prefixKeyView,
        cursor,
        rawBoundary,
        rawKeys,
        tailLookup,
        onOverlap: (pos) => {
          maxOverlap = deeperPos(maxOverlap, pos);
        },
        plan,
        lastValid,
        revisitTarget,
        retain,
        rowKey,
        snap,
        hasSnapshot,
        cleanPages,
      });
      if ("nextCursor" in outcome) {
        for (const k of rawKeys.keys()) trackedKeys.add(k);
        trackedSteps.push({ page: rawBoundary, keys: rawKeys });
      }
      return outcome;
    },
    onCapped: (resumeCursor, stepKeys, stepEntries) =>
      appendCappedTail({
        stepPagesList,
        stepParamsList,
        resumeCursor,
        prefixKeySource,
        prefixKeyView,
        stepKeys,
        stepEntries,
        maxOverlap,
        tailLookup,
        plan,
        retain,
        rowKey,
        snap,
        hasSnapshot,
        cleanPages,
      }),
  });
}

type HeadBridgeResult<P extends ListPage> =
  | { kind: "done"; data: ListData<P>; meta: HeadMeta; droppedTail: boolean }
  | { kind: "bridged"; data: ListData<P>; meta: HeadMeta; stepsUsed: number };

function joinBridgeOverlap<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  bridgeKeys: readonly ReadonlyMap<string, number>[];
  cursor: string;
  bridge: P;
  rawKeys: ReadonlyMap<string, number>;
  oldData: ListData<P>;
  overlap: PagePos;
  headMetaBase: HeadMeta;
  rowKey: (row: P["items"][number]) => string;
}): { data: ListData<P>; meta: HeadMeta } {
  const { pages, pageParams, bridgeKeys, cursor, bridge, rawKeys, oldData, overlap, headMetaBase, rowKey } = args;
  const matched = oldData.pages[overlap.pageIndex];
  const rest = matched ? matched.items.slice(overlap.rowIndex + 1) : [];
  const nextCursor = rest.length > 0 ? matched?.next_cursor : bridge.next_cursor;
  const mergedBridge: P = { ...bridge, items: rest.length > 0 ? [...bridge.items, ...rest] : bridge.items, next_cursor: nextCursor };
  const tailPages = oldData.pages.slice(overlap.pageIndex + 1);
  const tailParams = oldData.pageParams.slice(overlap.pageIndex + 1);
  const nextPages = [...pages, mergedBridge, ...tailPages];
  const nextParams = [...pageParams, cursor, ...tailParams];
  const prevMeta = getHeadMeta(oldData.pages[0]);
  const lastPage = tailPages.at(-1) ?? mergedBridge;
  const { pending: carriedPending, oldSplit } = carryPendingRange({
    prevPending: prevMeta?.pending,
    oldPages: oldData.pages,
    overlapPageIndex: overlap.pageIndex,
    mergedPage: mergedBridge,
    nextLength: nextPages.length,
    nextPageAt: (i) => nextPages[i],
    rowKey,
    prependedPages: pages.length,
    headChanged: true,
  });
  const verifiedDelta = carriedPending
    ? carryBridgeVerifiedKeys({
        prevKeys: prevMeta?.verifiedKeys,
        oldPages: oldData.pages,
        overlap,
        oldSplit,
        bridgeKeys: [...bridgeKeys, rawKeys],
        rowKey,
      })
    : undefined;
  return {
    data: { pages: nextPages, pageParams: nextParams },
    meta: {
      merged: false,
      checkpoints: new Map(headMetaBase.checkpoints),
      revisit: preserveRevisit(prevMeta?.revisit, lastPage, rowKey),
      pending: carriedPending,
      keyIndex: carriedPending ? prevMeta?.keyIndex : undefined,
      verifiedDelta,
      retainCache: carriedPending ? prevMeta?.retainCache : undefined,
    },
  };
}

function applyBridgeStep<P extends ListPage>(args: {
  pages: P[];
  pageParams: (string | undefined)[];
  bridgeKeys: ReadonlyMap<string, number>[];
  cursor: string;
  raw: P;
  rawKeys: ReadonlyMap<string, number>;
  oldData: ListData<P>;
  oldLookup: PageLookup;
  onOverlap: (pos: PagePos) => void;
  headMetaBase: HeadMeta;
  step: number;
  lastValid: PagePos | null;
  tailDropped: boolean;
  unverifiedAfter: number;
  retain: (row: P["items"][number]) => boolean;
  rowKey: (row: P["items"][number]) => string;
}): { done: HeadBridgeResult<P> } | { nextCursor: string } {
  const { pages, pageParams, bridgeKeys, cursor, raw, rawKeys, oldData, oldLookup, onOverlap, headMetaBase, step, lastValid, tailDropped, unverifiedAfter, retain, rowKey } = args;
  const filtered = filterPageWithRetain(raw, retain);
  const clipped = filtered.dropped;
  if (!filtered.page || filtered.page.items.length === 0) {
    return { done: { kind: "done", ...finishEmptyBoundary(pages, pageParams, cursor, clipped ? null : (raw.next_cursor ?? null), headMetaBase, rowKey), droppedTail: true } };
  }
  const bridge: P = clipped ? { ...filtered.page, next_cursor: null } : filtered.page;
  if (bridge.next_cursor == null) {
    return { done: { kind: "done", data: { pages: [...pages, bridge], pageParams: [...pageParams, cursor] }, meta: headMetaBase, droppedTail: true } };
  }
  const overlap = findOverlapIndexed(rawKeys.keys(), oldLookup);
  if (overlap) {
    onOverlap(overlap);
    if (unverifiedAfter !== -1 && overlap.pageIndex > unverifiedAfter) {
      if (lastValid && isAtOrPast(overlap, lastValid)) {
        return { done: { kind: "done", data: { pages: [...pages, bridge], pageParams: [...pageParams, cursor] }, meta: headMetaBase, droppedTail: tailDropped } };
      }
      pages.push(bridge);
      pageParams.push(cursor);
      bridgeKeys.push(rawKeys);
      return { nextCursor: bridge.next_cursor };
    }
    return {
      done: { kind: "bridged", ...joinBridgeOverlap({ pages, pageParams, bridgeKeys, cursor, bridge, rawKeys, oldData, overlap, headMetaBase, rowKey }), stepsUsed: step + 1 },
    };
  }
  pages.push(bridge);
  pageParams.push(cursor);
  bridgeKeys.push(rawKeys);
  return { nextCursor: bridge.next_cursor };
}

interface RefreshEnv<P extends ListPage> {
  oldData: ListData<P>;
  head: P;
  tailTracked: boolean;
  resyncGen?: number;
  hasRetain?: boolean;
  snap?: unknown;
  hasSnapshot?: boolean;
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
  cleanPages: ReadonlySet<ListPage> | undefined,
  unverifiedAfter = -1,
): Promise<HeadBridgeResult<P> | null> {
  const { oldData, head, fetchCursor, superseded, retain, rowKey } = env;
  const filteredHead = filterPageWithRetain(head, retain);
  if (filteredHead.dropped) {
    const cleanItems = filteredHead.page ? filteredHead.page.items : [];
    return { kind: "done", data: { pages: [{ ...head, items: cleanItems, next_cursor: null }], pageParams: [oldData.pageParams[0]] }, meta: { merged: false, checkpoints: new Map() }, droppedTail: true };
  }
  const lastValid = findLastValidRange(oldData.pages, 0, oldData.pages.length, retain, cleanPages);
  if (head.next_cursor == null || !lastValid) {
    return { kind: "done", data: { pages: [head], pageParams: [oldData.pageParams[0]] }, meta: headMetaBase, droppedTail: true };
  }
  const tailDropped = isTailDropped(env.hasRetain, false, lastValid, oldData.pages);
  const pages: P[] = [head];
  const pageParams: (string | undefined)[] = [oldData.pageParams[0]];
  const bridgeKeys: ReadonlyMap<string, number>[] = [headKeys];
  const prevMeta = getHeadMeta(oldData.pages[0]);
  const oldLookup = buildRangeLookup(oldData.pages, 0, oldData.pages.length, rowKey, prevMeta?.keyIndex);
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
        bridgeKeys,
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
        tailDropped,
        unverifiedAfter,
        retain,
        rowKey,
      }),
    onCapped: (resumeCursor, stepKeys, stepEntries) => {
      const cappedPlan: Extract<BoundaryPlan<P>, { kind: "revalidate" }> = {
        kind: "revalidate",
        prefixSource: [head],
        prefixParamSource: [oldData.pageParams[0]],
        prefixStart: 0,
        prefixEnd: 1,
        tailSource: oldData.pages,
        tailParamSource: oldData.pageParams,
        tailStart: 0,
        tailEnd: oldData.pages.length,
        cursor: resumeCursor,
        prefixMeta: headMetaBase,
        authoritative: prevMeta?.pending !== undefined ? true : undefined,
        resyncGen: prevMeta?.pending?.resyncGen ?? env.resyncGen,
        keyIndex: prevMeta?.keyIndex,
        retainCache: prevMeta?.retainCache,
        tailMayPrune: env.hasRetain !== false,
      };
      return {
        kind: "done",
        droppedTail: tailDropped,
        ...appendCappedTail({
          stepPagesList: pages.slice(1),
          stepParamsList: pageParams.slice(1),
          resumeCursor,
          prefixKeySource: prefixKeys,
          prefixKeyView: prefixKeys,
          stepKeys,
          stepEntries,
          maxOverlap,
          tailLookup: oldLookup,
          plan: cappedPlan,
          retain,
          rowKey,
          snap: env.snap,
          hasSnapshot: env.hasSnapshot === true,
          cleanPages,
        }),
      };
    },
  });
}

function tryFinishHeadRevisit<P extends ListPage>(args: {
  revisit: { targetKey?: string; round: number } | undefined;
  oldLookup: PageLookup;
  lastValid: PagePos;
  overlap: PagePos | null;
  cleanHead: P;
  headKeys: ReadonlyMap<string, number>;
  env: RefreshEnv<P>;
  cleanPages: ReadonlySet<ListPage> | undefined;
}): ListData<P> | null {
  const { revisit, oldLookup, lastValid, overlap, cleanHead, headKeys, env, cleanPages } = args;
  if (!revisit?.targetKey || !overlap) return null;
  const target = findKeyPosIndexed(revisit.targetKey, oldLookup);
  if (!target || isAtOrPast(target, lastValid) || !isAtOrPast(overlap, target)) return null;
  const spliced = spliceVerifiedTail({
    boundary: cleanHead,
    built: { pages: [cleanHead], pageParams: [env.oldData.pageParams[0]] },
    tailSource: env.oldData.pages,
    tailParamSource: env.oldData.pageParams,
    tailStart: 0,
    tailEnd: env.oldData.pages.length,
    overlap,
    hasSeenKey: (k) => headKeys.has(k),
    tailMayPrune: env.hasRetain !== false,
    retain: env.retain,
    rowKey: env.rowKey,
    cleanPages,
  });
  return spliced ? spliced.data : null;
}

function isTailDropped(
  hasRetain: boolean | undefined,
  clipped: boolean,
  lastValid: PagePos | null,
  oldPages: readonly ListPage[],
): boolean {
  if (hasRetain !== true) return false;
  if (clipped || !lastValid || lastValid.pageIndex < oldPages.length - 1) return true;
  const lastPage = oldPages.at(-1);
  return lastPage !== undefined && lastValid.rowIndex < lastPage.items.length - 1;
}

async function executeAuthoritativeResync<P extends ListPage>(
  env: RefreshEnv<P>,
  cleanPages: ReadonlySet<ListPage> | undefined,
  revisit?: { targetKey?: string; round: number },
): Promise<{ data: ListData<P>; meta: HeadMeta; prunedTail: boolean } | null> {
  const { oldData, head, fetchCursor, superseded, retain, rowKey } = env;
  const headKeys = collectUniqueRowKeys(head.items, rowKey);
  const filteredHead = filterPageWithRetain(head, retain);
  const clipped = filteredHead.dropped;
  const cleanHead: P = clipped
    ? { ...head, items: filteredHead.page ? filteredHead.page.items : [], next_cursor: null }
    : head;
  const headMetaBase = makeHeadOnlyMeta(cleanHead, rowKey);
  const lastValid = findLastValidRange(oldData.pages, 0, oldData.pages.length, retain, cleanPages);
  const tailDropped = isTailDropped(env.hasRetain, clipped, lastValid, oldData.pages);
  if (clipped || cleanHead.next_cursor == null || !lastValid) {
    return { data: { pages: [cleanHead], pageParams: [oldData.pageParams[0]] }, meta: headMetaBase, prunedTail: tailDropped };
  }
  const prevMeta = getHeadMeta(oldData.pages[0]);
  const oldLookup = buildRangeLookup(oldData.pages, 0, oldData.pages.length, rowKey, prevMeta?.keyIndex);
  const overlap = findOverlapIndexed(headKeys.keys(), oldLookup);
  if (overlap && isAtOrPast(overlap, lastValid)) {
    return { data: { pages: [cleanHead], pageParams: [oldData.pageParams[0]] }, meta: headMetaBase, prunedTail: tailDropped };
  }
  const headRevisitDone = tryFinishHeadRevisit({ revisit, oldLookup, lastValid, overlap, cleanHead, headKeys, env, cleanPages });
  if (headRevisitDone) {
    return { data: headRevisitDone, meta: headMetaBase, prunedTail: tailDropped };
  }
  const plan: Extract<BoundaryPlan<P>, { kind: "revalidate" }> = {
    kind: "revalidate",
    prefixSource: [cleanHead],
    prefixParamSource: [oldData.pageParams[0]],
    prefixStart: 0,
    prefixEnd: 1,
    tailSource: oldData.pages,
    tailParamSource: oldData.pageParams,
    tailStart: 0,
    tailEnd: oldData.pages.length,
    cursor: cleanHead.next_cursor,
    prefixMeta: headMetaBase,
    authoritative: true,
    resyncGen: env.resyncGen,
    revisitTargetKey: revisit?.targetKey,
    revisitRound: revisit?.round,
    keyIndex: prevMeta?.keyIndex,
    initialTailLookup: oldLookup,
    verifiedKeys: new Set<string>(headKeys.keys()),
    retainCache: prevMeta?.retainCache,
    initialOverlap: overlap,
    tailMayPrune: env.hasRetain !== false,
  };
  const res = await revalidateBoundary({
    plan,
    fetchCursor,
    superseded,
    retain,
    rowKey,
    snap: env.snap,
    hasSnapshot: env.hasSnapshot === true,
    cleanPages,
    maxSteps: MAX_BOUNDARY_PAGES,
  });
  return res ? { ...res, prunedTail: tailDropped } : null;
}

export type RefreshMode = "head" | "resync";

export interface ResolvedRefresh<P extends ListPage> {
  data: ListData<P>;
  meta: HeadMeta | undefined;
  trackTail: boolean;
  clearedResync: boolean;
  /** A reconnect pass kept older pages an earlier pass of the same sweep read, without reading them again. */
  reusedScanned: boolean;
}

async function resolvePlannedBoundary<P extends ListPage>(args: {
  env: RefreshEnv<P>;
  view: MergedView<P>;
  meta: HeadMeta;
  remainingSteps: number;
  cleanPages?: ReadonlySet<ListPage>;
}): Promise<ResolvedRefresh<P> | null> {
  const { env, view, meta, remainingSteps, cleanPages } = args;
  const { head, tailTracked, fetchCursor, superseded, retain, rowKey, hasRetain } = env;
  const plan = planBoundary({
    view,
    meta,
    headLength: head.items.length,
    rowKey,
    keep: retain,
    watchTail: tailTracked,
    skipPruneCheck: hasRetain === false,
    cleanPages,
  });
  if (plan.kind === "none") return { data: materializeView(view), meta, trackTail: false, clearedResync: false, reusedScanned: false };
  if (plan.kind === "prune") {
    const pruned = buildPrunedCommit(view, meta, head.items.length, retain, rowKey);
    return { data: pruned.data, meta: pruned.meta, trackTail: false, clearedResync: false, reusedScanned: false };
  }
  const revalidated = await revalidateBoundary({
    plan,
    fetchCursor,
    superseded,
    retain,
    rowKey,
    snap: env.snap,
    hasSnapshot: env.hasSnapshot === true,
    cleanPages,
    maxSteps: remainingSteps,
  });
  if (!revalidated) return null;
  return { data: revalidated.data, meta: revalidated.meta, trackTail: true, clearedResync: false, reusedScanned: false };
}

async function resolveResyncContinuation<P extends ListPage>(
  env: RefreshEnv<P>,
  prevSplit: number,
  cleanPages: ReadonlySet<ListPage> | undefined,
): Promise<ResolvedRefresh<P> | null> {
  const initial = mergeHeadCore(env.oldData, env.head, env.rowKey);
  let view = initial.view;
  let meta = initial.meta;
  let remainingSteps = MAX_BOUNDARY_PAGES;
  if (initial.disjoint) {
    const bridged = await bridgeHeadGap(env, initial.meta, initial.headKeys, cleanPages, prevSplit);
    if (!bridged) return null;
    if (bridged.kind === "done") {
      return {
        data: bridged.data,
        meta: bridged.meta,
        trackTail: bridged.droppedTail || env.tailTracked,
        clearedResync: bridged.meta.pending === undefined,
        reusedScanned: true,
      };
    }
    view = viewFromData(bridged.data);
    meta = bridged.meta;
    remainingSteps = MAX_BOUNDARY_PAGES - bridged.stepsUsed;
  } else if (env.head.next_cursor != null && prevSplit !== -1 && initial.overlapPageIndex > prevSplit) {
    const res = await executeAuthoritativeResync(env, cleanPages);
    if (!res) return null;
    return {
      data: res.data,
      meta: res.meta,
      trackTail: res.prunedTail || env.tailTracked,
      clearedResync: res.meta.pending === undefined,
      reusedScanned: false,
    };
  }
  const resolved = await resolvePlannedBoundary({ env, view, meta, remainingSteps, cleanPages });
  if (!resolved) return null;
  return {
    ...resolved,
    trackTail: resolved.trackTail || env.tailTracked,
    clearedResync: resolved.meta?.pending === undefined,
    reusedScanned: true,
  };
}

async function resolveResyncRefresh<P extends ListPage>(
  env: Omit<RefreshEnv<P>, "retain"> & { retain: ((row: P["items"][number]) => boolean) | undefined },
): Promise<ResolvedRefresh<P> | null> {
  const hasRetain = env.retain !== undefined;
  const effectiveRetain = env.retain ?? (() => true);
  const fullEnv: RefreshEnv<P> = { ...env, retain: effectiveRetain, hasRetain };
  const prevMeta = getHeadMeta(env.oldData.pages[0]);
  const cleanPages = hasRetain
    ? activeCleanPages(prevMeta?.retainCache, env.snap, env.hasSnapshot === true, effectiveRetain)
    : undefined;
  const prevPending = prevMeta?.pending;
  if (prevPending?.authoritative && prevPending.resyncGen !== undefined && prevPending.resyncGen === env.resyncGen) {
    if (prevPending.restartRevisit) {
      const res = await executeAuthoritativeResync(fullEnv, cleanPages, {
        targetKey: prevPending.revisitTargetKey,
        round: prevPending.revisitRound ?? 1,
      });
      if (!res) return null;
      return {
        data: res.data,
        meta: res.meta,
        trackTail: res.prunedTail || env.tailTracked,
        clearedResync: res.meta.pending === undefined,
        reusedScanned: true,
      };
    }
    const prevSplit = findPendingSplit(prevPending, env.oldData.pages, env.rowKey);
    if (prevSplit !== -1) {
      return resolveResyncContinuation(fullEnv, prevSplit, cleanPages);
    }
  }
  const res = await executeAuthoritativeResync(fullEnv, cleanPages);
  if (!res) return null;
  return {
    data: res.data,
    meta: res.meta,
    trackTail: res.prunedTail || env.tailTracked,
    clearedResync: res.meta.pending === undefined,
    reusedScanned: false,
  };
}

export async function resolveBoundedRefresh<P extends ListPage>(
  args: Omit<RefreshEnv<P>, "retain"> & { mode: RefreshMode; retain: ((row: P["items"][number]) => boolean) | undefined },
): Promise<ResolvedRefresh<P> | null> {
  if (args.mode === "resync") return resolveResyncRefresh(args);
  const initial = mergeHeadCore(args.oldData, args.head, args.rowKey);
  if (!args.retain) return { data: materializeView(initial.view), meta: undefined, trackTail: false, clearedResync: false, reusedScanned: false };
  const env: RefreshEnv<P> = { ...args, retain: args.retain, hasRetain: true };
  const prevMeta = getHeadMeta(args.oldData.pages[0]);
  const cleanPages = activeCleanPages(prevMeta?.retainCache, args.snap, args.hasSnapshot === true, args.retain);
  let view = initial.view;
  let meta = initial.meta;
  let remainingSteps = MAX_BOUNDARY_PAGES;
  if (initial.disjoint) {
    const bridged = await bridgeHeadGap(env, initial.meta, initial.headKeys, cleanPages);
    if (!bridged) return null;
    if (bridged.kind === "done") {
      return { data: bridged.data, meta: bridged.meta, trackTail: bridged.droppedTail || args.tailTracked, clearedResync: false, reusedScanned: false };
    }
    view = viewFromData(bridged.data);
    meta = bridged.meta;
    remainingSteps = MAX_BOUNDARY_PAGES - bridged.stepsUsed;
  }
  return resolvePlannedBoundary({ env, view, meta, remainingSteps, cleanPages });
}
