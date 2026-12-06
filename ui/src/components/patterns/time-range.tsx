import * as React from "react";
import { focusManager } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { CalendarClockIcon, CheckIcon, ChevronDownIcon, LinkIcon, PauseIcon, PinIcon, PlayIcon } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import {
  RELATIVE_PRESETS,
  coverage,
  describeRange,
  formatInstant,
  fromInputValue,
  nextDayStart,
  pinRange,
  presetAvailable,
  presetLabel,
  presetSeconds,
  rangeSearch,
  resolveRange,
  spanText,
  toInputValue,
  toUrlInstant,
  zoneLabel,
  type RelativePreset,
  type Resolved,
  type TimeRange,
  type Zone,
} from "@/lib/time-range";
import { cn } from "@/lib/utils";
import type { Retention } from "./scope";

const ZONE_KEY = "picket.tz";

function readZone(): Zone {
  try {
    return window.localStorage.getItem(ZONE_KEY) === "utc" ? "utc" : "local";
  } catch {
    return "local";
  }
}

const zoneListeners = new Set<() => void>();

/** The zone times are shown in: the browser's by default, or UTC. A per-browser preference. */
export function useZone(): [Zone, (z: Zone) => void] {
  const zone = React.useSyncExternalStore(
    (cb) => {
      zoneListeners.add(cb);
      return () => zoneListeners.delete(cb);
    },
    readZone,
    (): Zone => "local",
  );
  const set = React.useCallback((z: Zone) => {
    try {
      window.localStorage.setItem(ZONE_KEY, z);
    } catch {
      // Not persisted: the page still follows the choice until reload.
    }
    for (const cb of zoneListeners) cb();
  }, []);
  return [zone, set];
}

/** The current time, refreshed on the live tick: for what depends on "now" but not on the range. */
function useNow(): number {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), LIVE_TICK_MS);
    return () => window.clearInterval(id);
  }, []);
  return now;
}

/** How often a live relative range moves forward. */
export const LIVE_TICK_MS = 30_000;

/**
 * The one interval a page reads (DESIGN §6.1): every panel gets this `[from, to)`, so totals and
 * records agree. A relative range re-resolves on each tick while live; an absolute range, or a
 * paused one, stays where it is. `refresh` moves a paused relative range to now once.
 */
export function useResolvedRange(range: TimeRange, zone: Zone, live: boolean) {
  const [at, setAt] = React.useState(() => Date.now());
  const moving = range.kind === "relative" && live;
  const calendar = moving && presetSeconds(range.preset) === null;
  const key = range.kind === "relative" ? range.preset : `${range.from}/${range.to}`;
  const first = React.useRef(true);
  const prevKey = React.useRef(key);
  const refreshed = React.useRef(false);
  React.useEffect(() => {
    // A newly chosen or resumed live range is resolved at now unless already refreshed by the
    // caller's event handler; pausing holds its timestamp without scheduling a second render.
    const keyChanged = prevKey.current !== key;
    prevKey.current = key;
    const skip = first.current || refreshed.current;
    first.current = false;
    const once = !skip && (moving || keyChanged) ? window.setTimeout(() => setAt(Date.now()), 0) : undefined;
    const id = moving ? window.setInterval(() => setAt(Date.now()), LIVE_TICK_MS) : undefined;
    return () => {
      window.clearTimeout(once);
      window.clearInterval(id);
    };
  }, [moving, key]);
  React.useEffect(() => {
    refreshed.current = false;
  });
  const { resolved, rolloverAt } = React.useMemo(
    () => ({ resolved: resolveRange(range, at, zone), rolloverAt: calendar ? nextDayStart(at, zone) : 0 }),
    [range, at, zone, calendar],
  );
  const dayStart = resolved.from.getTime();
  const dayEnd = range.kind === "relative" && range.preset === "today" ? rolloverAt : resolved.to.getTime();
  const dayChanged = React.useCallback((now: number) => {
    if (!calendar) return false;
    const current = resolveRange(range, now, zone);
    const end = range.preset === "today" ? nextDayStart(now, zone) : current.to.getTime();
    return current.from.getTime() !== dayStart || end !== dayEnd;
  }, [calendar, range, zone, dayStart, dayEnd]);
  // For a live calendar window (Today/Yesterday), roll over right at midnight and on window focus
  // after midnight so the resolved day (and query key) advance before the next live tick.
  React.useEffect(() => {
    if (!calendar) return;
    const delay = Math.max(1, rolloverAt - Date.now() + 1);
    const midnight = window.setTimeout(() => setAt(Date.now()), delay);
    const unsubscribe = focusManager.subscribe((focused) => {
      if (!focused) return;
      const now = Date.now();
      if (dayChanged(now)) setAt(now);
    });
    return () => {
      window.clearTimeout(midnight);
      unsubscribe();
    };
  }, [calendar, rolloverAt, dayChanged]);
  const refresh = React.useCallback(() => {
    refreshed.current = true;
    setAt(Date.now());
  }, []);
  return { resolved, at, dayEnd, dayChanged, refresh };
}

export interface TimeRangeBarProps {
  value: TimeRange;
  onChange: (r: TimeRange) => void;
  zone: Zone;
  onZoneChange: (z: Zone) => void;
  /** The interval the page is showing. */
  resolved: Resolved;
  /** A relative range moves forward with time. False: it is held where it was when paused. */
  following: boolean;
  /** Left out where the page's reads always end now (preset windows): there is nothing to pause. */
  onFollowingChange?: (following: boolean) => void;
  /** How long each source the page reads is kept. Each is covered or not by itself (#123). */
  retention: Retention[];
  /** The search of a link to this page with range `r`: the page's filters and zone kept. */
  linkSearch?: (r: TimeRange) => Record<string, unknown>;
  /**
   * The presets this page's reads can answer. Core's metric and summary reads take four preset
   * windows only until API-NEEDS A-1; a page of those passes them here.
   */
  presets?: readonly RelativePreset[];
  /** False where the page's reads take preset windows only: the exact-interval form says where it works. */
  absolute?: boolean;
  className?: string;
}

function maxRetentionSeconds(retention: Retention[]): number | null {
  let max: number | null = null;
  for (const r of retention) {
    if (r.seconds === null) return null;
    if (max === null || r.seconds > max) max = r.seconds;
  }
  return max;
}

function PresetList({
  presets,
  value,
  retentionS,
  onSelect,
}: Readonly<{
  presets: readonly RelativePreset[];
  value: TimeRange;
  retentionS: number | null;
  onSelect: (p: RelativePreset) => void;
}>) {
  return (
    <ul>
      {presets.map((p) => {
        const available = presetAvailable(p, retentionS);
        const active = value.kind === "relative" && value.preset === p;
        return (
          <li key={p}>
            <button
              type="button"
              disabled={!available}
              aria-pressed={active}
              onClick={() => onSelect(p)}
              className={cn(
                "flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left text-body hover:bg-accent disabled:cursor-not-allowed disabled:text-muted-foreground disabled:hover:bg-transparent",
                active && "bg-accent font-medium",
              )}
            >
              <span>{presetLabel(p)}</span>
              {active && <CheckIcon className="size-3.5" aria-hidden />}
              {!available && retentionS !== null && <span className="text-caption">kept {spanText(retentionS)}</span>}
            </button>
          </li>
        );
      })}
    </ul>
  );
}

function RangeModeControl({
  value,
  following,
  onFollowingChange,
}: Readonly<{
  value: TimeRange;
  following: boolean;
  onFollowingChange?: (following: boolean) => void;
}>) {
  if (value.kind !== "relative") {
    return (
      <span className="inline-flex items-center gap-1 px-1 text-small text-muted-foreground" title="An exact interval never moves.">
        <PinIcon className="size-3.5" aria-hidden /> Pinned
      </span>
    );
  }
  if (!onFollowingChange) {
    return (
      <span className="inline-flex items-center gap-1 px-1 text-small text-muted-foreground" title="These figures are always read up to now; the page reads them again as time passes." data-slot="range-mode">
        <PlayIcon className="size-3.5" aria-hidden /> Ends now
      </span>
    );
  }
  const title = following
    ? "The window moves forward as time passes and new data is read. Pause to hold this interval."
    : "Held at this interval: nothing newer is read. Resume to follow new data.";
  return (
    <Button type="button" variant="ghost" size="sm" aria-pressed={following} onClick={() => onFollowingChange(!following)} title={title} className="font-normal" data-slot="range-mode">
      {following ? <PauseIcon aria-hidden /> : <PlayIcon aria-hidden />}
      {following ? "Live" : "Paused"}
    </Button>
  );
}

function RetentionGapNotice({ gap, zone }: Readonly<{ gap: Retention & { cov: ReturnType<typeof coverage> }; zone: Zone }>) {
  if (gap.cov.state === "full") return null;
  const kept = spanText(gap.seconds ?? 0);
  const at = formatInstant(gap.cov.retainedFrom, zone);
  const message =
    gap.cov.state === "none"
      ? `Nothing in this interval is retained in ${gap.what}: it keeps ${kept}, back to ${at}.`
      : `${capital(gap.what)} before ${at} is not retained (kept for ${kept}); the start of this interval is missing there.`;
  return (
    <output className="basis-full text-small text-attention-foreground" data-slot="range-coverage" data-source={gap.source}>
      {message}
    </output>
  );
}

/**
 * The shared time-range control (DESIGN §6.1; #123, #130): relative presets, calendar shortcuts
 * and an exact interval with seconds; the active timezone; whether the range is moving, paused
 * or pinned; what retention covers; links to the moving window or to exactly this interval.
 */
export function TimeRangeBar({ value, onChange, zone, onZoneChange, resolved, following, onFollowingChange, retention, linkSearch, presets = RELATIVE_PRESETS, absolute = true, className }: TimeRangeBarProps) {
  const [open, setOpen] = React.useState(false);
  const router = useRouter();
  const now = resolved.to.getTime();
  const clock = useNow();
  const rangeKey = value.kind === "relative" ? value.preset : `${value.from}/${value.to}`;
  // A preset is offered while any source still holds that much; each source's own gap is said below.
  const retentionS = maxRetentionSeconds(retention);
  const gaps = retention.map((r) => ({ ...r, cov: coverage(resolved, r.seconds, clock) })).filter((r) => r.cov.state !== "full");
  const copy = async (r: TimeRange, what: string) => {
    const nextSearch = linkSearch ? linkSearch(r) : rangeSearch(r);
    const href = router.buildLocation({ to: ".", search: ((prev: Record<string, unknown>) => ({ ...prev, window: undefined, ...nextSearch })) as never }).href;
    try {
      await navigator.clipboard.writeText(new URL(href, window.location.origin).toString());
      toast.success(`Copied a link to ${what}`);
    } catch {
      toast.error("Could not copy the link");
    }
  };
  const showEndDate = toInputValue(resolved.from, zone).slice(0, 10) !== toInputValue(resolved.to, zone).slice(0, 10);
  return (
    <div className={cn("flex flex-wrap items-center gap-x-2 gap-y-1.5", className)} data-slot="time-range">
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <Button variant="outline" size="sm" aria-label={`Time range: ${describeRange(value, zone)}`} className="max-w-full font-normal">
            <CalendarClockIcon aria-hidden />
            <span className="truncate font-medium">{describeRange(value, zone)}</span>
            <ChevronDownIcon className="text-muted-foreground" aria-hidden />
          </Button>
        </PopoverTrigger>
        <PopoverContent align="start" className="w-[min(92vw,34rem)] p-0">
          <div className="grid gap-0 sm:grid-cols-[11rem_1fr]">
            <div className="border-b p-2 sm:border-r sm:border-b-0">
              <div className="px-2 pb-1 text-caption font-medium text-muted-foreground">Moving window</div>
              <PresetList
                presets={presets}
                value={value}
                retentionS={retentionS}
                onSelect={(p) => {
                  onChange({ kind: "relative", preset: p });
                  setOpen(false);
                }}
              />
            </div>
            <div className="space-y-3 p-3">
              {absolute ? (
                <ExactForm
                  key={rangeKey}
                  resolved={resolved}
                  zone={zone}
                  onApply={(r) => {
                    onChange(r);
                    setOpen(false);
                  }}
                />
              ) : (
                <p className="text-small text-muted-foreground">
                  This page reads preset windows only. An exact interval with seconds is available in the query log, and will be here once core accepts it for
                  these figures.
                </p>
              )}
              <fieldset className="space-y-1">
                <legend className="text-caption font-medium text-muted-foreground">Timezone</legend>
                <div className="flex flex-wrap gap-1.5">
                  {(["local", "utc"] as const).map((z) => (
                    <Button key={z} type="button" size="sm" variant={zone === z ? "secondary" : "ghost"} aria-pressed={zone === z} onClick={() => onZoneChange(z)} className="font-normal">
                      {zoneLabel(z, resolved.to)}
                    </Button>
                  ))}
                </div>
              </fieldset>
              <div className="space-y-1 border-t pt-2">
                <div className="text-caption font-medium text-muted-foreground">Share</div>
                {value.kind === "relative" && (
                  <Button type="button" variant="ghost" size="sm" className="w-full justify-start font-normal" onClick={() => void copy(value, `the moving window (${presetLabel(value.preset).toLowerCase()})`)}>
                    <LinkIcon /> Copy link to this moving window
                  </Button>
                )}
                {absolute && (
                  <Button type="button" variant="ghost" size="sm" className="w-full justify-start font-normal" onClick={() => void copy(pinRange(value, now, zone), "exactly this interval")}>
                    <PinIcon /> Copy link to exactly this interval
                  </Button>
                )}
              </div>
            </div>
          </div>
        </PopoverContent>
      </Popover>

      <RangeModeControl value={value} following={following} onFollowingChange={onFollowingChange} />

      <span className="text-small text-muted-foreground" data-slot="range-resolved">
        {value.kind === "relative" && (
          <>
            {formatInstant(resolved.from, zone)} – {formatInstant(resolved.to, zone, { date: showEndDate })}
            {" · "}
          </>
        )}
        {spanText((resolved.to.getTime() - resolved.from.getTime()) / 1000)} · {zoneLabel(zone, resolved.to)}
      </span>

      {gaps.map((g) => (
        <RetentionGapNotice key={g.source} gap={g} zone={zone} />
      ))}
    </div>
  );
}

const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

interface DraftField {
  text: string;
  /** Captured instant and DST flags from initial bounds, zone conversion, or the edit in `zoneKey`. */
  parsed: ReturnType<typeof fromInputValue>;
  /** Effective zone key active when `text` and `parsed` were captured. */
  zoneKey: string;
}

function effectiveZoneKey(zone: Zone): string {
  if (zone === "utc") return "utc";
  let name = "";
  try {
    name = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
  } catch {
    // Fall back to fixed-date reference offsets when Intl zone name is unavailable.
  }
  const jan = new Date(Date.UTC(2026, 0, 1)).getTimezoneOffset();
  const jul = new Date(Date.UTC(2026, 6, 1)).getTimezoneOffset();
  return `local:${name}:${jan}:${jul}`;
}

function useEffectiveZoneKey(zone: Zone): string {
  const current = effectiveZoneKey(zone);
  const [, refreshZone] = React.useReducer((revision: number) => revision + 1, 0);
  React.useEffect(() => {
    if (zone !== "local") return;
    const sync = () => {
      if (effectiveZoneKey("local") !== current) refreshZone();
    };
    const unsubscribe = focusManager.subscribe((focused) => {
      if (focused) sync();
    });
    window.addEventListener("focus", sync);
    return () => {
      unsubscribe();
      window.removeEventListener("focus", sync);
    };
  }, [zone, current]);
  return current;
}

function makeField(d: Date, zone: Zone, zoneKey: string): DraftField {
  const whole = new Date(toUrlInstant(d));
  return { text: toInputValue(whole, zone), parsed: { date: whole, adjusted: false, ambiguous: false }, zoneKey };
}

function parseDraftEdit(text: string, zone: Zone, zoneKey: string): DraftField {
  return { text, parsed: fromInputValue(text, zone), zoneKey };
}

function convertField(field: DraftField, toZone: Zone, toZoneKey: string): DraftField {
  if (field.zoneKey === toZoneKey) return field;
  if (!field.parsed) return { ...field, zoneKey: toZoneKey };
  return makeField(field.parsed.date, toZone, toZoneKey);
}

type FlaggedEndpoint = "From" | "To" | null;

function pickFlaggedEndpoint(fromFlag: boolean, toFlag: boolean): FlaggedEndpoint {
  if (fromFlag) return "From";
  if (toFlag) return "To";
  return null;
}

function validateExactDraft(
  f: ReturnType<typeof fromInputValue>,
  t: ReturnType<typeof fromInputValue>,
): { problem: string | null; adjusted: FlaggedEndpoint; twice: FlaggedEndpoint } {
  if (!f) return { problem: "From is not a date and time.", adjusted: null, twice: null };
  if (!t) return { problem: "To is not a date and time.", adjusted: null, twice: null };
  if (f.date.getTime() >= t.date.getTime()) return { problem: "To must be after From.", adjusted: null, twice: null };
  return {
    problem: null,
    adjusted: pickFlaggedEndpoint(f.adjusted, t.adjusted),
    twice: pickFlaggedEndpoint(f.ambiguous, t.ambiguous),
  };
}

function syncFieldsForZone(
  from: DraftField,
  to: DraftField,
  dirty: boolean,
  resolved: Resolved,
  nextZone: Zone,
  nextZoneKey: string,
): [DraftField, DraftField] {
  if (!dirty) return [makeField(resolved.from, nextZone, nextZoneKey), makeField(resolved.to, nextZone, nextZoneKey)];
  return [convertField(from, nextZone, nextZoneKey), convertField(to, nextZone, nextZoneKey)];
}

function ExactForm({ resolved, zone, onApply }: { resolved: Resolved; zone: Zone; onApply: (r: TimeRange) => void }) {
  const zoneKey = useEffectiveZoneKey(zone);
  const [from, setFrom] = React.useState<DraftField>(() => makeField(resolved.from, zone, zoneKey));
  const [to, setTo] = React.useState<DraftField>(() => makeField(resolved.to, zone, zoneKey));
  const [dirty, setDirty] = React.useState(false);
  const [shownZoneKey, setShownZoneKey] = React.useState(zoneKey);
  if (shownZoneKey !== zoneKey) {
    setShownZoneKey(zoneKey);
    const [nextFrom, nextTo] = syncFieldsForZone(from, to, dirty, resolved, zone, zoneKey);
    setFrom(nextFrom);
    setTo(nextTo);
  }
  const id = React.useId();
  const f = from.parsed;
  const t = to.parsed;
  const { problem, adjusted, twice } = validateExactDraft(f, t);
  return (
    <form
      className="space-y-2"
      onSubmit={(e) => {
        e.preventDefault();
        if (problem || !f || !t) return;
        onApply({ kind: "absolute", from: toUrlInstant(f.date), to: toUrlInstant(t.date) });
      }}
    >
      <div className="text-caption font-medium text-muted-foreground">Exact interval ({zone === "utc" ? "UTC" : "browser time"})</div>
      <div className="grid gap-2 sm:grid-cols-2">
        <div className="space-y-1">
          <Label htmlFor={`${id}-from`}>From</Label>
          <Input
            id={`${id}-from`}
            type="datetime-local"
            step={1}
            value={from.text}
            onChange={(e) => {
              setFrom(parseDraftEdit(e.target.value, zone, effectiveZoneKey(zone)));
              setDirty(true);
            }}
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor={`${id}-to`}>To</Label>
          <Input
            id={`${id}-to`}
            type="datetime-local"
            step={1}
            value={to.text}
            onChange={(e) => {
              setTo(parseDraftEdit(e.target.value, zone, effectiveZoneKey(zone)));
              setDirty(true);
            }}
          />
        </div>
      </div>
      {problem && (
        <p role="alert" className="text-small text-critical-foreground">
          {problem}
        </p>
      )}
      {adjusted && (
        <p role="status" className="text-small text-attention-foreground">
          {adjusted} names a time the clocks skipped in this zone (a daylight-saving change); the next existing time is used. Switch to UTC to avoid this.
        </p>
      )}
      {twice && (
        <p role="status" className="text-small text-attention-foreground">
          {twice} names a time that happened twice in this zone (the clocks went back); the first of the two is used. Switch to UTC to choose the other.
        </p>
      )}
      <Button type="submit" size="sm" disabled={!!problem}>
        Apply interval
      </Button>
    </form>
  );
}
