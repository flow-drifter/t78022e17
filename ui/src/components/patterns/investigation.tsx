import * as React from "react";
import { useNavigate, useSearch } from "@tanstack/react-router";
import type { Window } from "@/api/types";
import { DEFAULT_RANGE, contextSearch, legacyWindow, nextDayStart, parseRange, presetSeconds, rangeSearch, resolveRange, toUrlInstant, type Resolved, type Scope, type TimeRange, type Zone } from "@/lib/time-range";
import { useRetention, type HistorySource, type Retention } from "./scope";
import { LIVE_TICK_MS, useResolvedRange, useZone, type TimeRangeBarProps } from "./time-range";

/** The preset windows core's metric and summary reads take until they accept an interval (API-NEEDS A-1). */
export const WINDOW_PRESETS = ["1h", "6h", "24h", "72h"] as const;

export interface InvestigationOptions {
  /** What the page's history is read from. Each source's retention is stated by itself. */
  sources: readonly HistorySource[];
  /**
   * The page's reads take a preset window ending now and nothing else (API-NEEDS A-1). The bar
   * then offers those windows only, has nothing to pause, and says "Ends now".
   */
  windowsOnly?: boolean;
  fallback?: TimeRange;
}

export interface Investigation {
  range: TimeRange;
  setRange: (r: TimeRange) => void;
  zone: Zone;
  /** "all", or one edge's id. */
  edge: string;
  setEdge: (edge: string) => void;
  /** The one interval every panel of the page shows (DESIGN §6.1). */
  interval: Resolved;
  /** True while the interval moves forward with time and new data is read. */
  following: boolean;
  /**
   * The interval as a read sends it. While following, `to` is left out: what arrives during the
   * read belongs to the window. Paused or exact, `to` is sent, so nothing newer is read.
   */
  bounds: () => { from: string; to: string | undefined };
  /** The preset window, for a read that takes nothing else; null when the range is not one. */
  window: Window | null;
  /** How often reads repeat: the live tick while following, never while held. */
  refetchInterval: number | false;
  /**
   * The part of a query key that names the range. A followed window is one key (its data moves in
   * place); a held or exact interval is a key of its own.
   */
  key: string;
  /** The search of a link to another investigation page, keeping range, zone and edge. */
  linkSearch: (scope?: Scope) => ReturnType<typeof contextSearch>;
  /** Sets an exact interval, as dragged across a chart. */
  selectSpan: (from: Date, to: Date) => void;
  retention: Retention[];
  /** Spread on `<TimeRangeBar />`. */
  bar: TimeRangeBarProps;
}

/**
 * The time range and scope of an investigation page, from its URL, with everything that follows
 * from them (DESIGN §6.1): the interval, what a read sends, whether and how often reads repeat,
 * links that keep the context, and the range bar's props. A page calls this once; its panels
 * take what they need from the result, so they cannot disagree.
 */
export function useInvestigation({ sources, windowsOnly = false, fallback = DEFAULT_RANGE }: InvestigationOptions): Investigation {
  const search: Record<string, unknown> = useSearch({ strict: false });
  const navigate = useNavigate();
  const [stored, setStored] = useZone();
  const { range: sRange, from, to, window: legacy, tz, edge: sEdge } = search;
  // A link made in another zone is read in that zone; otherwise the reader's preference applies.
  const zone: Zone = tz === "utc" || tz === "local" ? tz : stored;
  const range = React.useMemo(() => {
    const r = parseRange({ range: sRange, from, to, window: legacy }, fallback);
    return windowsOnly && legacyWindow(r) === null ? fallback : r;
  }, [sRange, from, to, legacy, fallback, windowsOnly]);
  const [wantsFollow, setWantsFollow] = React.useState(true);
  const following = range.kind === "relative" && (windowsOnly || wantsFollow);
  const { resolved, refresh } = useResolvedRange(range, zone, following);
  const retention = useRetention(sources);
  const edge = typeof sEdge === "string" && sEdge ? sEdge : "all";

  const patch = React.useCallback((next: Record<string, unknown>) => void navigate({ to: ".", search: ((prev: Record<string, unknown>) => ({ ...prev, ...next })) as never }), [navigate]);
  const setRange = React.useCallback(
    (r: TimeRange) => {
      refresh();
      patch({ window: undefined, ...rangeSearch(r) });
    },
    [patch, refresh],
  );
  const setFollowing = React.useCallback(
    (next: boolean) => {
      setWantsFollow(next);
      refresh();
    },
    [refresh],
  );
  const setEdge = React.useCallback((e: string) => patch({ edge: e === "all" ? undefined : e }), [patch]);
  const setZone = React.useCallback(
    (z: Zone) => {
      if (following && presetSeconds(range.preset) === null) refresh();
      setStored(z);
      // A zone the link carried is replaced, not left to override the choice just made.
      if (tz !== undefined) patch({ tz: z === "utc" ? "utc" : undefined });
    },
    [following, range, refresh, setStored, tz, patch],
  );

  const calendar = following && presetSeconds(range.preset) === null;

  // Reads take the interval at the moment they are sent: a followed rolling window resolves at
  // now, while a followed calendar window stays aligned with its keyed calendar day, caps a
  // rolled-over Today key to its own half-open day [from, nextDayStart), and triggers a rollover
  // refresh if midnight has already passed before the next live tick.
  const bounds = React.useCallback(() => {
    const open = following && range.preset !== "yesterday";
    if (calendar) {
      const current = resolveRange(range, Date.now(), zone);
      const rolled = toUrlInstant(current.from) !== toUrlInstant(resolved.from);
      if (rolled) refresh();
      const to =
        range.preset === "yesterday"
          ? toUrlInstant(resolved.to)
          : rolled
            ? toUrlInstant(new Date(nextDayStart(resolved.from.getTime(), zone)))
            : undefined;
      return { from: toUrlInstant(resolved.from), to };
    }
    const r = following ? resolveRange(range, Date.now(), zone) : resolved;
    return { from: toUrlInstant(r.from), to: open ? undefined : toUrlInstant(r.to) };
  }, [resolved, range, following, calendar, zone, refresh]);

  // A followed calendar window's day boundaries depend on both the effective timezone and the
  // calendar day, so timezone changes and midnight rollovers key and fetch it separately; rolling
  // windows have timezone-independent bounds.
  const key = following
    ? calendar
      ? `${range.preset}:${zone}:${toUrlInstant(resolved.from)}`
      : range.preset
    : `${toUrlInstant(resolved.from)}/${toUrlInstant(resolved.to)}`;
  const linkSearch = React.useCallback((scope: Scope = {}) => contextSearch(range, { edge: edge === "all" ? undefined : edge, ...scope }, zone), [range, edge, zone]);
  const selectSpan = React.useCallback((a: Date, b: Date) => setRange({ kind: "absolute", from: toUrlInstant(a), to: toUrlInstant(b) }), [setRange]);

  const bar: TimeRangeBarProps = {
    value: range,
    onChange: setRange,
    zone,
    onZoneChange: setZone,
    resolved,
    following,
    onFollowingChange: windowsOnly ? undefined : setFollowing,
    retention,
    linkSearch: (r) => ({ ...rangeSearch(r), tz: zone === "utc" ? "utc" : undefined }),
    presets: windowsOnly ? WINDOW_PRESETS : undefined,
    absolute: !windowsOnly,
  };
  return {
    range,
    setRange,
    zone,
    edge,
    setEdge,
    interval: resolved,
    following,
    bounds,
    window: legacyWindow(range),
    refetchInterval: following ? LIVE_TICK_MS : false,
    key,
    linkSearch,
    selectSpan,
    retention,
    bar,
  };
}
