import { ChartFilters, ChartTotal, DecisionFilters, decisionColours } from "./chart-filters";
import { required } from "../src/lib/required";
import { timestamp } from "./time";
import { useRef, useState, type ReactNode } from "react";
import { DeviceArt } from "./art";
import {
  Funnel,
  X,
  ChevronDown,
  ArrowUpRight,
  Monitor,
  File,
  Shuffle,
} from "lucide-react";
import {
  AlertIcon,
  Choice,
  ClearErrorContext,
  FactList,
  Identity,
  InheritedField,
  LinkRow,
  ListSearch,
  MultiCheck,
  Note,
  Panels,
  Pop,
  Section,
  SettingInput,
  SettingLabel,
  SettingsGroup,
  State,
  Toggle,
  alertColour,
  alertTone,
  editMark,
  settingCaption,
  type ChoiceOption,
  type Dependency,
  type FactRow,
  type PanelItem,
} from "./primitives";
export {
  AlertIcon,
  Choice,
  ClearErrorContext,
  FactList,
  Identity,
  InheritedField,
  LinkRow,
  ListSearch,
  MultiCheck,
  Note,
  Panels,
  Pop,
  Section,
  SettingInput,
  SettingLabel,
  SettingsGroup,
  State,
  Toggle,
  alertColour,
  alertTone,
  editMark,
  settingCaption,
  type ChoiceOption,
  type Dependency,
  type FactRow,
  type PanelItem,
};
import {
  buckets,
  tickTime,
  shortestRange,
  rangeLabel,
  fmt,
  names,
  online,
  type Data,
  type Alert,
  type Feed,
  type Go,
  type Log,
  type TimeSpan,
} from "./model";

export function withUniqueKeys<T>(items: readonly T[], baseKey: (item: T) => string) {
  const counts = new Map<string, number>();
  return items.map((item) => {
    const base = baseKey(item);
    const seen = counts.get(base) ?? 0;
    counts.set(base, seen + 1);
    return { item, key: seen === 0 ? base : `${base}#${seen}` };
  });
}
export function OverrideFilter({
  title,
  count,
  pending = false,
  ctx,
}: {
  title?: string;
  count: number;
  pending?: boolean;
  ctx: { overridesOnly: boolean; toggleOverrides: () => void };
}) {
  const button = (
    <button
      type="button"
      className="override-filter"
      aria-pressed={ctx.overridesOnly}
      title={ctx.overridesOnly ? "Show all settings" : "Show overrides only"}
      onClick={ctx.toggleOverrides}
    >
      {ctx.overridesOnly ? <X size={14} /> : <Funnel size={14} />}
      {count === 1 ? "1 override" : `${count} overrides`}
    </button>
  );
  return title ? (
    <>
      <div className="inheritance">
        <strong>{title}</strong>
        {button}
      </div>
      {ctx.overridesOnly && !count && !pending && <EmptyOverrides showAll={ctx.toggleOverrides} />}
    </>
  ) : (
    button
  );
}

export function EmptyOverrides({ showAll }: { showAll: () => void }) {
  return (
    <Note>
      No overrides.{" "}
      <button type="button" className="text-link" onClick={showAll}>
        Show all settings
      </button>
    </Note>
  );
}

type InventoryDevice = Data["unifi"][number];

export function DeviceLabel({ device, detail, go }: { device: InventoryDevice; detail?: ReactNode; go?: Go }) {
  const standalone = "standalone" in device;
  const connected = standalone ? device.standalone.online : online(device);
  const status = connected ? "Online" : "Offline";
  const label = (
    <span className="device-label" title={device.name}>
      <i className={"dot " + (connected ? "green" : "gray")} title={"Currently " + status.toLowerCase()} aria-label={status} />
      <DeviceArt device={device} size={25} />
      <span>
        {device.name}
        {detail && <small>{detail}</small>}
      </span>
    </span>
  );
  if (!go) return label;
  const page = standalone || "adoption" in device ? "unifi" : "clients";
  return (
    <a className="text-link" {...go.link(page, device.id)}>
      {label} <ArrowUpRight aria-hidden />
    </a>
  );
}
export function UnknownDevice({ address }: { address?: string }) {
  return (
    <span className="device-label unidentified">
      <Monitor size={19} />
      <span>
        Unknown device{address && <small>{address}</small>}
      </span>
    </span>
  );
}
export function GatewayLabel({ data, edge, go }: { data: Data; edge: string; go?: Go }) {
  const gatewayId = data.edges.find((e) => e.id === edge)?.gatewayId;
  const gateway = data.unifi.find((d) => d.id === gatewayId);
  return gateway ? <DeviceLabel device={gateway} go={go} /> : data.edge(edge);
}

function ProfileChoices({ data, ids, go }: Readonly<{ data: Data; ids: string[]; go?: Go }>) {
  const [search, setSearch] = useState("");
  const term = search.trim().toLowerCase();
  const items = ids.flatMap((id) => data.profiles.find((p) => p.id === id) ?? []);
  const visible = term
    ? items.filter((p) => [p.name, p.id, p.dns_name].join(" ").toLowerCase().includes(term))
    : items;
  return (
    <>
      {items.length > 6 && <ListSearch label="Filter profiles" value={search} onChange={(e) => setSearch(e.target.value)} />}
      <div className="scope-profiles">
        {visible.map((p) => <ProfileLabel key={p.id} id={p.id} data={data} go={go} />)}
        {!visible.length && <p>No matching profiles</p>}
      </div>
    </>
  );
}

export function ProfileList({
  data,
  ids,
  label,
  go,
  empty = "None",
  limit = 3,
  preview = false,
  leading,
}: Readonly<{
  data: Data;
  ids: string[];
  label: string;
  go?: Go;
  empty?: ReactNode;
  limit?: number;
  preview?: boolean;
  leading?: ReactNode;
}>) {
  if (!ids.length) return leading ? <div className="chips">{leading}</div> : empty;
  const overflow = ids.length > limit;
  if (preview) {
    return (
      <div className="chips">
        {leading}
        {ids.slice(0, limit).map((id) => (
          <ProfileLabel key={id} id={id} data={data} go={go} />
        ))}
        {overflow && (
          <Pop
            label={label}
            triggerLabel={`+${ids.length - limit} more, ${label}`}
            buttonClass="text-link"
            trigger={<>+{ids.length - limit} more</>}
          >
            <ProfileChoices data={data} ids={ids} go={go} />
          </Pop>
        )}
      </div>
    );
  }
  if (overflow) {
    const button = (
      <Pop
        label={label}
        triggerLabel={`${ids.length} profiles, ${label}`}
        buttonClass="text-link"
        trigger={
          <>
            {ids.length} profiles <ChevronDown size={14} aria-hidden />
          </>
        }
      >
        <ProfileChoices data={data} ids={ids} go={go} />
      </Pop>
    );
    return leading ? <span className="chips">{leading}{button}</span> : button;
  }
  return (
    <span className="chips">
      {leading}
      {ids.map((id) => (
        <ProfileLabel key={id} id={id} data={data} go={go} />
      ))}
    </span>
  );
}

export function profileOptions(data: Data): ChoiceOption[] {
  return data.profiles.map((p) => ({ value: p.id, label: <ProfileLabel data={data} id={p.id} /> }));
}
export function ProfileLabel({ data, id, go }: { data: Data; id?: string | null; go?: Go }) {
  const p = data.profiles.find((x) => x.id === id);
  if (!p) return <span className="muted">—</span>;
  const chip = <span className={"profile " + (p.colour ?? "")}>{p.name}</span>;
  return go ? (
    <a {...go.link("profiles", p.id)}>
      {chip}
    </a>
  ) : (
    chip
  );
}

export function TestResult({
  target,
  at,
  passed,
  outcome = passed ? "Passed" : "Failed",
  children,
}: {
  target: string;
  at: string;
  passed: boolean;
  outcome?: string;
  children: ReactNode;
}) {
  return (
    <Section title="Last test · Demo" action={<span className={passed ? "green" : "red"}>{outcome}</span>}>
      <p>{target} · {timestamp(at)}</p>
      {children}
    </Section>
  );
}

export const feedSource = (f: Feed) => f.providerName ?? "Manual";

const categories = {
  privacy: {
    label: "Privacy",
    symbol: (
      <>
        <rect x="1" y="10" width="11" height="9" rx="2" stroke="none" fill="currentColor" />
        <path d="M3.5 11V8a3 3 0 0 1 6 0v3" />
      </>
    ),
  },
  security: {
    label: "Security",
    symbol: (
      <>
        <circle cx="5.5" cy="13.5" r="4" />
        <path d="M10 13.5h8m-4 0v3m4-3v4" />
      </>
    ),
  },
  mixed: { label: "Mixed", symbol: <Shuffle y={6} size={14} style={{ strokeWidth: 3 }} /> },
} as const;
export const categoryName = (category: Feed["category"]) => categories[category ?? "mixed"].label;

function FeedGlyph({ category = "mixed", source }: { category: Feed["category"]; source?: "Provider" | "Manual" }) {
  if (category === "mixed" && !source) return <Shuffle size={18} style={{ strokeWidth: 2.5 }} aria-hidden />;
  const { symbol } = categories[category];
  return (
    <svg
      width="18"
      height="18"
      viewBox={source ? "0 0 20 20" : "-1 2 21 21"}
      aria-hidden
      fill="none"
      stroke="currentColor"
      strokeWidth="2.25"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <g transform={category === "mixed" && source ? "translate(0 2) scale(.9)" : undefined}>{symbol}</g>
      {source === "Provider" && <path d="M12 1.5a6.5 6.5 0 0 1 6.5 6.5M12 5a3 3 0 0 1 3 3" strokeWidth="1.9" />}
      {source === "Manual" && <File x={10.6} y={-0.6} size={10.5} style={{ strokeWidth: 3.4 }} />}
    </svg>
  );
}
export function FeedIcon({ feed, large = false }: { feed: Feed; large?: boolean }) {
  const source = feed.provider ? "Provider" : "Manual";
  const { label } = categories[feed.category ?? "mixed"];
  const description = source + " feed · " + label;
  return (
    <span className={"feed-emblem" + (large ? " emblem" : " mini-feed")} role="img" aria-label={description} title={description}>
      <FeedGlyph category={feed.category} source={source} />
    </span>
  );
}

export function FeedIdentity({ feed, total, go }: { feed: Feed; total: number; go: Go }) {
  const { provider } = feed;
  return (
    <Identity icon={<FeedIcon feed={feed} large />} title={`${fmt(total)} active ${total === 1 ? "record" : "records"}`}>
      {provider ? (
        <a className="text-link" title="View feed provider" {...go.link("providers", provider)}>
          {feedSource(feed)} <ArrowUpRight aria-hidden />
        </a>
      ) : "Manual"}
      <span>· {feed.format} · {categoryName(feed.category)}</span>
    </Identity>
  );
}

export function FeedCategory({ category = "mixed" }: { category: Feed["category"] }) {
  const { label } = categories[category];
  return (
    <span className="feed-label">
      <FeedGlyph category={category} />
      {label}
    </span>
  );
}

export function FeedLink({ feed, go, showType }: { feed: Feed; go: Go; showType?: boolean }) {
  return <LinkRow go={go} showType={showType} page="feeds" id={feed.id} label={feed.name} icon={<FeedIcon feed={feed} />} />;
}

export function AlertLink({ alert, go }: { alert?: Alert; go: Go }) {
  return alert ? (
    <a className="text-link" title={alert.name} {...go.link("alerts", alert.id)}>
      Open alert <ArrowUpRight aria-hidden />
    </a>
  ) : null;
}

export function OfflineNotice({ edge, ctx, children }: { edge: string; ctx: { data: Data; go: Go }; children: ReactNode }) {
  const alert = ctx.data.alerts.find((a) => a.kind === "edge_offline" && a.edge === edge && a.state === "open");
  return (
    <Note severity="critical" title="Gateway offline" action={<AlertLink alert={alert} go={ctx.go} />}>
      <p>{children}</p>
    </Note>
  );
}

export { decisionColours };
export const decisionTone = (l: Log) => decisionColours[names[l.decision] ?? ""] ?? "gray";
export function Outcome({ l }: { l: Log }) {
  return <State tone={decisionTone(l)}>{names[l.decision] || l.decision}</State>;
}

type ChartPart = [colour: string, count: number, label: string];
export type ChartPoint = { time: number; end?: number; total: number | null; parts: ChartPart[]; note?: string; missing?: boolean };
export type ChartThreshold = { value: number; label: string; tone?: "amber" | "blue" };

const day = new Intl.DateTimeFormat("en-GB", { day: "2-digit", month: "short" });
const clock = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
function formatClockStamp(t: number, precise: boolean) {
  const label = clock.format(t);
  if (!precise) return label.slice(0, 5);
  const ms = Math.floor(t % 1000);
  return ms ? label + "." + String(ms).padStart(3, "0") : label;
}

export function interval({ time, end }: Pick<ChartPoint, "time" | "end">) {
  if (end === undefined) return day.format(time);
  const precise = Boolean(time % 60000 || end % 60000);
  const next = day.format(time) !== day.format(end) ? day.format(end) + " " : "";
  return day.format(time) + " " + formatClockStamp(time, precise) + " – " + next + formatClockStamp(end, precise);
}

// Keep the primary series first in the tooltip and on top of the stack.
function BarStack({ peak, values }: { peak: number; values: ChartPart[] }) {
  const total = values.reduce((sum, [, count]) => sum + count, 0);
  if (!total) return null;
  return (
    <div className="bar-stack" style={{ height: `${(total / peak) * 100}%` }}>
      {values.map(
        ([colour, count], i) =>
          count > 0 && <span key={colour} style={{ background: `var(--${colour})`, flex: count, order: i === 0 ? 1 : 0 }} />,
      )}
    </div>
  );
}

function isMissingPoint(p: ChartPoint): boolean {
  return p.missing ?? p.total === null;
}

function describePointTotal(p: ChartPoint, unit: string): string | undefined {
  if (isMissingPoint(p)) return "Data unavailable";
  if (p.total === null) return undefined;
  return unit + " " + fmt(p.total);
}

function describeChartPoint(p: ChartPoint, unit: string) {
  return [
    interval(p),
    describePointTotal(p, unit),
    ...(p.parts.length > 1 ? p.parts.map(([, count, label]) => label + " " + fmt(count)) : []),
    p.note,
  ]
    .filter(Boolean)
    .join(", ");
}

function nextChartIndex(key: string, current: number, length: number): number | null {
  if (key === "Home") return 0;
  if (key === "End") return length - 1;
  if (key === "ArrowLeft" || key === "ArrowDown") return Math.max(0, current - 1);
  if (key === "ArrowRight" || key === "ArrowUp") return Math.min(length - 1, current + 1);
  return null;
}

function MiniChartBars({ points, summary, peak }: { points: ChartPoint[]; summary: string; peak: number }) {
  return (
    <figure className="bars mini" aria-label={summary} title={summary}>
      {points.map((p) => (
        <div key={`${p.time}-${p.end ?? ""}`} className={"bucket" + (isMissingPoint(p) ? " missing" : "")}>
          <BarStack peak={peak} values={p.parts} />
        </div>
      ))}
    </figure>
  );
}

function ChartTooltip({
  points,
  point,
  hover,
  lo,
  hi,
  unit,
}: {
  points: ChartPoint[];
  point: ChartPoint;
  hover: number;
  lo: number;
  hi: number;
  unit: string;
}) {
  const spanSelection = lo >= 0 && hi > lo ? { start: points[lo], end: points[hi] } : undefined;
  return (
    <div
      className="chart-tip"
      aria-hidden="true"
      data-side={hover < points.length / 2 ? "right" : "left"}
      style={{ "--position": `${((hover + 0.5) / points.length) * 100}%` } as React.CSSProperties}
    >
      {spanSelection?.start && spanSelection.end ? (
        interval({ ...spanSelection.start, end: spanSelection.end.end })
      ) : (
        <ChartTooltipPoint point={point} unit={unit} />
      )}
    </div>
  );
}

function ChartTooltipPoint({ point, unit }: { point: ChartPoint; unit: string }) {
  return (
    <>
      <strong>{interval(point)}</strong>
      {isMissingPoint(point) ? (
        "Data unavailable"
      ) : (
        <>
          {point.total !== null && (
            <div>
              {unit}
              <b>{fmt(point.total)}</b>
            </div>
          )}
          {point.parts.length > 1 && (
            <div className="chart-values">
              {point.parts.map(([tone, count, label]) => (
                <span key={label}>
                  {label}
                  <b style={{ color: tone === "blue-fill" ? "var(--blue)" : "var(--" + tone + ")" }}>{fmt(count)}</b>
                </span>
              ))}
            </div>
          )}
          {point.note}
        </>
      )}
    </>
  );
}

export function ChartBars({
  points,
  summary,
  unit,
  mini = false,
  empty,
  peak,
  threshold,
  className = "",
  zoom,
}: {
  points: ChartPoint[];
  summary: string;
  unit: string;
  mini?: boolean;
  empty?: string;
  peak?: number;
  threshold?: ChartThreshold;
  className?: string;
  zoom?: { range: TimeSpan; select: (span: TimeSpan) => void };
}) {
  const [hover, setHover] = useState<number | null>(null);
  const [anchor, setAnchor] = useState<number | null>(null);
  const touchStart = useRef(0);
  const dataMax = Math.max(peak ?? 1, ...points.map((p) => p.total ?? 0));
  const showThreshold =
    !mini &&
    threshold !== undefined &&
    threshold.value > 0 &&
    dataMax > 0 &&
    threshold.value <= dataMax * 3;
  const max = showThreshold ? Math.max(dataMax, threshold.value) : dataMax;
  const first = points[0];
  if (!first) return <p>Data unavailable</p>;
  if (mini) return <MiniChartBars points={points} summary={summary} peak={max} />;

  const point = hover === null ? undefined : points[hover];
  const lo = Math.min(anchor ?? -1, hover ?? -1);
  const hi = Math.max(anchor ?? -1, hover ?? -1);
  const selectable = !!zoom;
  const emptyText = empty ?? (unit === "Changes" ? "No record changes" : "No queries recorded");
  const indexAt = (e: React.PointerEvent<HTMLDivElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    return Math.min(points.length - 1, Math.max(0, Math.floor(((e.clientX - box.left) * points.length) / box.width)));
  };
  function cancel() {
    setAnchor(null);
    setHover(null);
  }
  function select(a: number, b: number) {
    if (!zoom) return;
    const { range } = zoom;
    const start = points[Math.min(a, b)]?.time;
    const end = points[Math.max(a, b)]?.end;
    if (start == null || end == null) return;
    // Keep the smallest selection centred on the chosen bars and inside the current window.
    const duration = Math.max(shortestRange, end - start);
    const from = Math.max(range.from, Math.min(range.to - duration, (start + end - duration) / 2));
    if (duration < range.to - range.from) zoom.select({ from, to: from + duration });
    cancel();
  }
  function handleKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    const i = hover ?? 0;
    const next = nextChartIndex(e.key, i, points.length);
    if (selectable && (e.key === "Enter" || e.key === " ")) {
      select(anchor ?? i, i);
    } else if (e.key === "Escape") {
      cancel();
    } else if (next !== null) {
      setAnchor(selectable && e.shiftKey ? (anchor ?? i) : null);
      setHover(next);
    } else {
      return;
    }
    e.preventDefault();
    e.stopPropagation();
  }
  return (
    <div
      className={"bars " + className}
      role="slider"
      aria-label={summary}
      aria-valuemin={1}
      aria-valuemax={points.length}
      aria-valuenow={(hover ?? 0) + 1}
      aria-valuetext={describeChartPoint(point ?? first, unit)}
      tabIndex={0}
      data-zoom={selectable || undefined}
      onFocus={() => setHover((index) => index ?? 0)}
      onPointerMove={(e) => setHover(indexAt(e))}
      onPointerEnter={(e) => setHover(indexAt(e))}
      onPointerLeave={(e) => {
        if (e.pointerType !== "touch" && anchor === null) setHover(null);
      }}
      onPointerDown={(e) => {
        if (e.button !== 0 || !e.isPrimary) return;
        if (e.pointerType === "touch") {
          touchStart.current = e.clientX;
          e.currentTarget.focus({ preventScroll: true });
        }
        setHover(indexAt(e));
        if (selectable) {
          e.currentTarget.setPointerCapture(e.pointerId);
          setAnchor(indexAt(e));
        }
      }}
      onPointerCancel={cancel}
      onPointerUp={(e) => {
        if (anchor === null || !e.isPrimary) return;
        if (e.pointerType === "touch" && Math.abs(e.clientX - touchStart.current) < 8) {
          setAnchor(null);
          setHover(indexAt(e));
        } else select(anchor, indexAt(e));
      }}
      onBlur={cancel}
      onKeyDown={handleKeyDown}
    >
      {points.map((p, i) => {
        const marked = i === hover || (lo >= 0 && i >= lo && i <= hi);
        return (
          <div key={`${p.time}-${p.end ?? ""}`} className={"bucket" + (isMissingPoint(p) ? " missing" : "") + (marked ? " marked" : "")}>
            <BarStack peak={max} values={p.parts} />
          </div>
        );
      })}
      {showThreshold && (
        <div
          className={"chart-threshold " + (threshold.tone ?? "amber")}
          style={{ bottom: `${Math.min(100, (threshold.value / max) * 100)}%` }}
          title={threshold.label}
          aria-hidden="true"
        />
      )}
      {!point && points.every((p) => !isMissingPoint(p) && (p.total === 0 || p.total === null)) && (
        <small className="chart-empty">{emptyText}</small>
      )}
      {point && hover !== null && <ChartTooltip points={points} point={point} hover={hover} lo={lo} hi={hi} unit={unit} />}
    </div>
  );
}

export function ChangeChart({
  series,
  label,
  range,
}: {
  series: { time: number; added: number; removed: number; total?: number }[];
  label: string;
  range?: TimeSpan;
}) {
  const [selected, select] = useState<string[]>([]);
  const added = series.reduce((sum, row) => sum + row.added, 0);
  const removed = series.reduce((sum, row) => sum + row.removed, 0);
  const showAdded = !selected.length || selected.includes("Added");
  const showRemoved = !selected.length || selected.includes("Removed");
  return (
    <>
      <ChartFilters className="decision-figures figures change-figures" label="Filter record changes"
        items={[{ id: "Added", colour: "green" }, { id: "Removed", colour: "red" }]}
        selected={selected} onChange={select}>
        {(name) => <>
          <small>{name}</small>
          <strong>{name === "Added" ? "+" + fmt(added) : "−" + fmt(removed)}</strong>
        </>}
      </ChartFilters>
      <ChartBars
        className="changes"
        summary={label + (showAdded ? ", " + fmt(added) + " added" : "") + (showRemoved ? ", " + fmt(removed) + " removed" : "")}
        unit="Changes"
        points={series.map((s, i) => ({
          time: s.time,
          end: range && (series[i + 1]?.time ?? range.to),
          total: (showAdded ? s.added : 0) + (showRemoved ? s.removed : 0),
          parts: [
            ...(showAdded ? [["mint", s.added, "Added"] as ChartPart] : []),
            ...(showRemoved ? [["coral", s.removed, "Removed"] as ChartPart] : []),
          ],
          note: s.total === undefined ? undefined : fmt(s.total) + " active records",
        }))}
      />
    </>
  );
}

type ActivityProps = { range: TimeSpan } & (
  | { logs: Log[]; size?: "mini" | "panel" }
  | { logs: Log[]; size: "large"; figures: ReactNode }
  | { logs: Log[]; size: "timeline"; onZoom: (span: TimeSpan) => void }
  | { logs: { ts: string; decision: string }[]; size: "lookup"; meanMs: number | null }
);

function activityOutcome(decision: string, lookup: boolean) {
  if (!lookup) return names[decision] ?? decision;
  if (decision === "block") return "Block verdicts";
  if (decision === "servfail") return "Failed";
  return "Other verdicts";
}

function activityCountLabel(n: number, lookup: boolean) {
  if (lookup) return `${fmt(n)} ${n === 1 ? "lookup" : "lookups"}`;
  return `${fmt(n)} ${n === 1 ? "query" : "queries"}`;
}

function activitySummary(
  points: ReturnType<typeof buckets>,
  range: TimeSpan,
  logCount: number,
  lookup: boolean,
) {
  const blocked = points.reduce((sum, p) => sum + p.blocked, 0);
  const refused = points.reduce((sum, p) => sum + p.refused, 0);
  const rewritten = points.reduce((sum, p) => sum + p.rewritten, 0);
  const failed = points.reduce((sum, p) => sum + p.failed, 0);
  const time = tickTime(range);
  const period = range.hours ? rangeLabel(range) : time(range.from) + " – " + time(range.to);
  const counts = lookup
    ? `${fmt(blocked)} block verdicts · ${fmt(failed)} failed`
    : `${fmt(blocked)} blocked · ${fmt(refused)} refused · ${fmt(failed)} failed · ${fmt(rewritten)} rewritten`;
  return `${period} · ${activityCountLabel(logCount, lookup)} · ${counts}`;
}

function buildActivityParts(p: ReturnType<typeof buckets>[number], lookup: boolean): ChartPart[] {
  const parts: ChartPart[] = [
    ["blue-fill", p.total - p.blocked - p.refused - p.failed - p.rewritten, lookup ? "Other verdicts" : "Allowed"],
    ["coral", p.blocked, lookup ? "Block verdicts" : "Blocked"],
  ];
  if (!lookup) parts.push(["gold", p.refused, "Refused"]);
  parts.push(["violet", p.failed, "Failed"]);
  if (!lookup) parts.push(["teal", p.rewritten, "Rewritten"]);
  return parts;
}

function ActivityHeader({
  props,
  visibleCount,
  selected,
  onSelect,
}: {
  props: ActivityProps;
  visibleCount: number;
  selected: string[];
  onSelect: (next: string[]) => void;
}) {
  if (props.size === "large") return <>{props.figures}</>;
  const lookup = props.size === "lookup";
  const source = props.logs;
  const blockRate = source.length
    ? ((100 * source.filter((row) => row.decision === "block").length) / source.length).toFixed(1) + "%"
    : "—";
  const avgTime = props.size === "lookup" && props.meanMs !== null ? `${Number(props.meanMs.toFixed(1))} ms` : "—";
  return (
    <>
      <div className="chart-context">
        <ChartTotal total={source.length} visible={visibleCount} lookup={lookup} />
        {props.size === "lookup" ? (
          <small title="Average duration of all timed provider calls, excluding cached results">
            Avg. time {avgTime}
          </small>
        ) : (
          <small>Block rate {blockRate}</small>
        )}
      </div>
      <DecisionFilters
        decisions={source.map((row) => activityOutcome(row.decision, lookup))}
        selected={selected}
        onChange={onSelect}
        layout={lookup ? "lookup" : "panel"}
      />
    </>
  );
}

export function Activity(props: ActivityProps) {
  const { logs: source, range, size } = props;
  const [selected, select] = useState<string[]>([]);
  const lookup = size === "lookup";
  const logs = selected.length ? source.filter((row) => selected.includes(activityOutcome(row.decision, lookup))) : source;
  const mini = size === "mini";
  const timeline = size === "timeline";
  const points = buckets(logs, range, size === "large" || timeline ? 48 : 24);
  const max = Math.max(1, ...points.map((p) => p.total));
  const time = tickTime(range);
  const zoom = timeline && range.to - range.from > shortestRange ? { range, select: props.onZoom } : undefined;
  const bars = (
    <ChartBars
      mini={mini}
      unit={lookup ? "Lookups" : "Queries"}
      summary={activitySummary(points, range, logs.length, lookup)}
      zoom={zoom}
      points={points.map((p) => ({ ...p, parts: buildActivityParts(p, lookup) }))}
    />
  );
  if (mini) return bars;
  const ticks = (
    <div className={range.hours ? "ticks" : "ticks zoomed"}>
      {[0, 1, 2, 3].map((i) => {
        const pt = required(points[(i * points.length) / 4], "chart point");
        return <span key={i}>{timestamp(pt.time, time(pt.time), { inline: true })}</span>;
      })}
      <span>{timestamp(range.to, range.hours ? "Now" : time(range.to), { inline: true })}</span>
    </div>
  );
  if (timeline) {
    return (
      <section className="volume" aria-label="Queries over time">
        <div className="scale" aria-hidden="true">
          <span>{max}</span>
          <span>{max % 2 === 0 ? max / 2 : ""}</span>
          <span>0</span>
        </div>
        {bars}
        {ticks}
      </section>
    );
  }
  return (
    <div className={"activity" + (size === "large" ? " large" : "")}>
      <ActivityHeader props={props} visibleCount={logs.length} selected={selected} onSelect={select} />
      {bars}
      {ticks}
    </div>
  );
}
export function QueryList({ data, logs, go, scope }: { data: Data; logs: Log[]; go: Go; scope?: string }) {
  return (
    <>
      {logs.slice(0, 6).map((l) => (
        <LinkRow
          key={l.id}
          go={go}
          page="queries"
          id={l.id}
          label={
            <>
              <span className="domain">{data.display(l.qname)}</span>
              <small className="query-stamp">{timestamp(l.ts, undefined, { inline: true })}</small>
            </>
          }
          meta={<Outcome l={l} />}
        />
      ))}
      {logs.length === 0 ? (
        <p className="muted">No queries in this time range.</p>
      ) : (
        <a className="text-link" {...go.link("queries", undefined, scope)}>
          View queries <ArrowUpRight size={14} />
        </a>
      )}
    </>
  );
}
