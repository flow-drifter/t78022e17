import { useDecisions } from "./view-state";
import { formatNames } from "./feed-files";
import { ChartTotal, DecisionFilters } from "./chart-filters";
import { decisionColours } from "./decisions";
import { ChartBars, type ChartPart } from "./charts";
export {
  ChangeChart,
  ChartBars,
  interval,
  type ChartPart,
} from "./charts";
import { disabledLabel } from "../src/features/feeds/state";
import { required } from "../src/lib/required";
import { timestamp } from "./time";
import { useState, type ReactNode } from "react";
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
  DisabledMark,
  Identity,
  LinkRow,
  ListSearch,
  Note,
  Pop,
  Section,
  State,
  type ChoiceOption,
} from "./primitives";
export {
  AlertIcon,
  Choice,
  ClearErrorContext,
  DisabledMark,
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
} from "./primitives";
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

export function EmptyOverrides({ showAll }: Readonly<{ showAll: () => void }>) {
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

export function DeviceLabel({ device, detail, go }: Readonly<{ device: InventoryDevice; detail?: ReactNode; go?: Go }>) {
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
export function UnknownDevice({ address }: Readonly<{ address?: string }>) {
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
/** Keeps a short name's number beside what it numbers, as in “office-001”, where a line would break at the hyphen. */
function keepNumbers(name: string) {
  const parts = name.split(/(?<=^|\s)(\S{1,14}-\d+)(?=\s|$)/);
  if (parts.length === 1) return name;
  return <span>{parts.map((part, i) => (i % 2 ? <span className="nowrap" key={part}>{part}</span> : part))}</span>;
}
export function ProfileLabel({ data, id, go }: Readonly<{ data: Data; id?: string | null; go?: Go }>) {
  const p = data.profiles.find((x) => x.id === id);
  if (!p) return <span className="muted">—</span>;
  const chip = <span className={"profile " + (p.colour ?? "")} title={p.name}>{keepNumbers(p.name)}</span>;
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
}: Readonly<{
  target: string;
  at: string;
  passed: boolean;
  outcome?: string;
  children: ReactNode;
}>) {
  return (
    <Section title="Last test · Demo" action={<span className={passed ? "green" : "red"}>{outcome}</span>}>
      <p>{target} · {timestamp(at)}</p>
      {children}
    </Section>
  );
}

export const feedSource = (f: Feed) => f.providerName ?? (f.picket ? "Picket" : "Manual");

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

function FeedGlyph({ category = "mixed", source }: Readonly<{ category: Feed["category"]; source?: "Provider" | "Manual" }>) {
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
export function FeedIcon({ feed, large = false }: Readonly<{ feed: Feed; large?: boolean }>) {
  const source = feed.provider ? "Provider" : "Manual";
  const { label } = categories[feed.category ?? "mixed"];
  const description = source + " feed · " + label;
  return (
    <span className={"feed-emblem" + (large ? " emblem" : " mini-feed")} role="img" aria-label={description} title={description}>
      <FeedGlyph category={feed.category} source={source} />
    </span>
  );
}

/** The feed providers in the words of Core. */
export const providerStates = (data: Pick<Data, "providers">) => data.providers.map(({ id, values }) => ({ id, enabled: values.enabled !== "No" }));

export function FeedIdentity({ feed, total, data, go }: Readonly<{ feed: Feed; total: number; data: Data; go: Go }>) {
  const { provider } = feed;
  const disabled = disabledLabel(feed, providerStates(data));
  return (
    <Identity icon={<FeedIcon feed={feed} large />} title={`${fmt(total)} active ${total === 1 ? "record" : "records"}`}>
      {disabled && <><DisabledMark>{disabled}</DisabledMark> · </>}
      {provider ? (
        <a className="text-link" title="View feed provider" {...go.link("providers", provider)}>
          {feedSource(feed)} <ArrowUpRight aria-hidden />
        </a>
      ) : "Manual"}
      <span>· {formatNames[feed.format]} · {categoryName(feed.category)}</span>
    </Identity>
  );
}

export function FeedCategory({ category = "mixed" }: Readonly<{ category: Feed["category"] }>) {
  const { label } = categories[category];
  return (
    <span className="feed-label">
      <FeedGlyph category={category} />
      {label}
    </span>
  );
}

export function FeedLink({ feed, go, showType }: Readonly<{ feed: Feed; go: Go; showType?: boolean }>) {
  return <LinkRow go={go} showType={showType} page="feeds" id={feed.id} label={feed.name} disabled={feed.enabled === false} icon={<FeedIcon feed={feed} />} />;
}

export function AlertLink({ alert, go }: { alert?: Alert; go: Go }) {
  return alert ? (
    <a className="text-link" title={alert.name} {...go.link("alerts", alert.id)}>
      Open alert <ArrowUpRight aria-hidden />
    </a>
  ) : null;
}

export function OfflineNotice({ edge, ctx, children }: Readonly<{ edge: string; ctx: { data: Data; go: Go }; children: ReactNode }>) {
  const alert = ctx.data.alerts.find((a) => a.kind === "edge_offline" && a.edge === edge && a.state === "open");
  return (
    <Note severity="critical" title="Gateway offline" action={<AlertLink alert={alert} go={ctx.go} />}>
      <p>{children}</p>
    </Note>
  );
}

export const decisionTone = (l: Log) => decisionColours[names[l.decision] ?? ""] ?? "gray";
export function Outcome({ l }: Readonly<{ l: Log }>) {
  return <State tone={decisionTone(l)}>{names[l.decision] || l.decision}</State>;
}

type ActivityProps = { range: TimeSpan } & (
  | { logs: Log[]; size?: "mini" | "panel" }
  | { logs: Log[]; size: "large"; figures: ReactNode; decisions: string[] }
  | { logs: Log[]; size: "timeline"; onZoom: (span: TimeSpan) => void; decisions: string[]; filtered: boolean }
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
  shown: readonly string[],
) {
  const time = tickTime(range);
  const period = range.hours ? rangeLabel(range) : time(range.from) + " – " + time(range.to);
  const counts = (
    lookup
      ? ([["Block verdicts", "blocked"], ["Failed", "failed"]] as const)
      : ([["Blocked", "blocked"], ["Refused", "refused"], ["Failed", "failed"], ["Rewritten", "rewritten"]] as const)
  )
    .filter(([label]) => !shown.length || shown.includes(label))
    .map(([label, key]) => `${fmt(points.reduce((sum, p) => sum + p[key], 0))} ${label.toLowerCase()}`);
  return [period, activityCountLabel(logCount, lookup), ...counts].join(" · ");
}

function buildActivityParts(p: ReturnType<typeof buckets>[number], lookup: boolean, shown: readonly string[]): ChartPart[] {
  const parts: ChartPart[] = [
    lookup
      ? ["blue-fill", p.total - p.blocked - p.refused - p.failed - p.rewritten, "Other verdicts"]
      : ["mint", p.total - p.blocked - p.refused - p.failed - p.rewritten, "Allowed"],
    ["coral", p.blocked, lookup ? "Block verdicts" : "Blocked"],
  ];
  if (!lookup) parts.push(["gold", p.refused, "Refused"]);
  parts.push(["violet", p.failed, "Failed"]);
  if (!lookup) parts.push(["blue-fill", p.rewritten, "Rewritten"]);
  // A category left out was not counted, which is not the same as none.
  return shown.length ? parts.filter(([, , label]) => shown.includes(label)) : parts;
}

function ActivityHeader({
  props,
  visibleCount,
  selected,
  onSelect,
}: Readonly<{
  props: ActivityProps;
  visibleCount: number;
  selected: string[];
  onSelect: (next: string[]) => void;
}>) {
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

function emptyActivity(props: ActivityProps, shown: readonly string[]) {
  if (props.size === "lookup") return shown.length ? "No lookups match this selection" : "No lookups recorded";
  if (shown.length || (props.size === "timeline" && props.filtered)) return "No matching queries";
  return undefined;
}

export function Activity(props: ActivityProps) {
  const { logs: source, range, size } = props;
  const lookup = size === "lookup";
  const inAddress = useDecisions();
  const [ownSelected, setOwnSelected] = useState<string[]>([]);
  // The charts of lists and Overview are given what is chosen. Lookups have outcomes of their own.
  const [selected, setSelected] = size === undefined || size === "panel" ? inAddress : [ownSelected, setOwnSelected];
  const logs = selected.length ? source.filter((row) => selected.includes(activityOutcome(row.decision, lookup))) : source;
  const mini = size === "mini";
  const timeline = size === "timeline";
  const shown = size === "large" || timeline ? props.decisions : selected;
  const points = buckets(logs, range, size === "large" || timeline ? 48 : 24);
  const max = Math.max(1, ...points.map((p) => p.total));
  const time = tickTime(range);
  const zoom = timeline && range.to - range.from > shortestRange ? { range, select: props.onZoom } : undefined;
  const bars = (
    <ChartBars
      mini={mini}
      unit={lookup ? "Lookups" : "Queries"}
      summary={activitySummary(points, range, logs.length, lookup, shown)}
      zoom={zoom}
      empty={emptyActivity(props, shown)}
      points={points.map((p) => ({ ...p, parts: buildActivityParts(p, lookup, shown) }))}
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
      <ActivityHeader props={props} visibleCount={logs.length} selected={selected} onSelect={setSelected} />
      {bars}
      {ticks}
    </div>
  );
}
export function QueryList({ data, logs, go, scope }: Readonly<{ data: Data; logs: Log[]; go: Go; scope?: string }>) {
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
