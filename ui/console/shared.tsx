import { ChartFilters, ChartTotal, DecisionFilters, decisionColours } from "./chart-filters";
import { required } from "../demo/required";
import { timestamp } from "./time";
import { newKind } from "./catalog";
import { createContext, useId, useRef, useState, type ComponentProps, type ReactNode } from "react";
import { DeviceArt } from "./art";
import { Select } from "@base-ui/react/select";
import { Popover } from "@base-ui/react/popover";
import { Tabs } from "@base-ui/react/tabs";
import { Switch } from "@base-ui/react/switch";
import {
  type LucideIcon,
  Check,
  CircleQuestionMark,
  Funnel,
  RotateCcw,
  X,
  ChevronDown,
  ChevronRight,
  ArrowUpRight,
  Info,
  TriangleExclamationPoint,
  Bell,
  Monitor,
  Binoculars,
  ChartColumn,
  Gauge,
  File,
  Files,
  List,
  Shuffle,
  ChartGantt,
  FileSearch,
  Search,
  RotateCcwClock,
  Settings,
  Network,
} from "lucide-react";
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
  type Page,
  type SelectTab,
  type TimeSpan,
} from "./model";

export const ClearErrorContext = createContext<(() => void) | undefined>(undefined);

export function withUniqueKeys<T>(items: readonly T[], baseKey: (item: T) => string) {
  const counts = new Map<string, number>();
  return items.map((item) => {
    const base = baseKey(item);
    const seen = counts.get(base) ?? 0;
    counts.set(base, seen + 1);
    return { item, key: seen === 0 ? base : `${base}#${seen}` };
  });
}

export function editMark(edited?: boolean) {
  return edited ? { "data-edited": true, "aria-description": "Unsaved change" } : {};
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

// Keep the full name for assistive technology, setting search and deep links.
// Only fixed numeric units move beside the value. Qualifiers like (UTC) stay put.
export function settingCaption(label: string) {
  const match = / \((days|minutes|seconds|ms|MiB|%)\)$/.exec(label);
  return match ? { text: label.slice(0, match.index), unit: match[1] } : { text: label };
}

export function SettingInput(props: ComponentProps<"input"> & { "aria-label": string }) {
  const { unit } = settingCaption(props["aria-label"]);
  if (!unit) return <input {...props} />;
  return (
    <span className="unit-input" data-unit={unit}>
      <input {...props} />
      <span aria-hidden="true">{unit}</span>
    </span>
  );
}

export function SettingLabel({ label, help, htmlFor }: { label: string; help?: string; htmlFor?: string }) {
  const { text } = settingCaption(label);
  const caption = htmlFor ? <label htmlFor={htmlFor}>{text}</label> : text;
  if (!help) return caption;
  return (
    <span className="setting-label">
      {caption}
      <Popover.Root modal={false}>
        <Popover.Trigger type="button" className="setting-help" aria-label={"Help for " + label} openOnHover closeDelay={100}>
          <CircleQuestionMark size={14} aria-hidden />
        </Popover.Trigger>
        <Popover.Portal>
          <Popover.Positioner className="floating" side="top" sideOffset={5} collisionPadding={10}>
            <Popover.Popup className="popup setting-explanation">
              <Popover.Title>{text}</Popover.Title>
              <Popover.Description>{help}</Popover.Description>
            </Popover.Popup>
          </Popover.Positioner>
        </Popover.Portal>
      </Popover.Root>
    </span>
  );
}

export function InheritedField({
  label,
  headingIcon: Icon,
  resetLabel,
  help,
  description,
  source = "Picket default",
  baseline,
  reset,
  children,
  inline = false,
}: {
  label: string;
  headingIcon?: LucideIcon;
  resetLabel?: string;
  source?: string;
  description?: string;
  help?: string;
  baseline: string;
  reset?: () => void;
  children: ReactNode;
  inline?: boolean;
}) {
  const status = reset ? "Overridden" : source;
  const caption = <SettingLabel label={label} help={help} />;
  const { unit } = settingCaption(label);
  return (
    <fieldset className={"inherited-field" + (inline ? " edge-field" : "")} aria-label={label + " · " + status}>
      <div className={Icon ? "field-source section-title" : "field-source"}>
        {Icon ? <h3><Icon size={16} aria-hidden />{caption}</h3> : caption}
        {description && <small className="field-description">{description}</small>}
        <small className={reset ? "blue" : "muted"} title={status}>
          {status}
        </small>
      </div>
      {children}
      {reset && (
        <button
          type="button"
          className="icon reset-field"
          title={"Reset to " + source + " · " + baseline + (unit && baseline !== "No cap" ? " " + unit : "")}
          aria-label={resetLabel ?? "Reset " + label + " to default"}
          onClick={reset}
        >
          <RotateCcw size={14} />
        </button>
      )}
    </fieldset>
  );
}

// The option or button owns the selected state and keyboard interaction.
export function MultiCheck() {
  return (
    <span className="multi-check" aria-hidden>
      <Check size={12} strokeWidth={3} />
    </span>
  );
}

export type Dependency = {
  page: "groups" | "proxies" | "secrets" | "stores" | "queues";
  select: (id: string) => void;
  trigger: React.RefObject<HTMLButtonElement | null>;
  unifi?: boolean;
  coreRequired?: boolean;
  encrypted?: boolean;
  lookup?: boolean;
  independent?: boolean;
};

export type ChoiceOption = { value: string; label: ReactNode };

export function Choice({
  value,
  options,
  label,
  onChange,
  small = false,
  create,
  unavailable,
  inherited,
  edited,
}: {
  value: string;
  options: readonly ChoiceOption[];
  label: string;
  onChange: (id: string) => void;
  small?: boolean;
  unavailable?: (id: string) => string | undefined;
  create?: Omit<Dependency, "select" | "trigger"> & { open: (request: Dependency) => void };
  inherited?: ReactNode;
  edited?: boolean;
}) {
  const trigger = useRef<HTMLButtonElement>(null);
  const selected = options.find((opt) => opt.value === value)?.label;
  const items: ChoiceOption[] = create
    ? [...options, { value: "$create", label: <span className="blue">+ Create {newKind(create.page)}</span> }]
    : [...options];
  return (
    <Select.Root
      modal={false}
      value={inherited !== undefined && selected === undefined ? null : value}
      onValueChange={(v) => {
        if (create && v === "$create") {
          const { open, ...request } = create;
          open({ ...request, select: onChange, trigger });
        } else if (v !== null) onChange(v);
      }}
      items={items}
    >
      <Select.Trigger ref={trigger} {...editMark(edited)} className={"choice" + (small ? " small" : "")} aria-label={label}>
        <Select.Value
          className="choice-value"
          title={typeof selected === "string" ? selected : undefined}
          placeholder={inherited}
        >
          {value === "" ? inherited : undefined}
        </Select.Value>
        <Select.Icon>
          <ChevronDown size={14} />
        </Select.Icon>
      </Select.Trigger>
      <Select.Portal>
        <Select.Positioner className="floating" sideOffset={6} align="start" alignItemWithTrigger={false}>
          <Select.Popup className="popup choices">
            <Select.List>
              {items.map((opt) => {
                const reason = unavailable?.(opt.value);
                return (
                  <Select.Item className="option" key={opt.value} value={opt.value} disabled={!!reason}>
                    <Select.ItemText>{opt.label}</Select.ItemText>
                    {reason ? <small>{reason}</small> : <Check className="single-check" aria-hidden size={14} />}
                  </Select.Item>
                );
              })}
            </Select.List>
          </Select.Popup>
        </Select.Positioner>
      </Select.Portal>
    </Select.Root>
  );
}
export function Pop({
  trigger,
  label,
  children,
  active = false,
  buttonClass = "icon",
}: {
  trigger: ReactNode;
  label: string;
  children: ReactNode;
  active?: boolean;
  buttonClass?: string;
}) {
  return (
    <Popover.Root modal={false}>
      <Popover.Trigger className={buttonClass + (active ? " selected" : "")} aria-label={label} title={label}>
        {trigger}
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Positioner className="floating" sideOffset={8} align="end" collisionPadding={10}>
          <Popover.Popup className="popup pop">
            <Popover.Title className="pop-title">{label}</Popover.Title>
            {children}
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}
export function Toggle({
  value,
  onChange,
  label,
  help,
  inline,
  edited,
}: {
  value: boolean;
  onChange: (v: boolean) => void;
  label: string;
  help?: string;
  inline?: boolean;
  edited?: boolean;
}) {
  const id = useId();
  const control = (
    <Switch.Root id={help ? id : undefined} aria-label={label} className="switch" {...editMark(edited)} checked={value} onCheckedChange={onChange}>
      <Switch.Thumb />
    </Switch.Root>
  );
  if (inline) return control;
  if (help) return (
    <div className="setting">
      <SettingLabel label={label} help={help} htmlFor={id} />
      {control}
    </div>
  );
  return (
    <label className="setting">
      <span>{label}</span>
      {control}
    </label>
  );
}
const panelIcons = {
  Overview: Binoculars,
  Timeline: ChartGantt,
  "Recorded evidence": FileSearch,
  History: RotateCcwClock,
  Activity: ChartColumn,
  Performance: Gauge,
  Records: List,
  File,
  Files,
  Settings,
  Assignments: Network,
};
export type PanelItem = { label: keyof typeof panelIcons; content: ReactNode };

export function Panels({
  items,
  tab,
  setTab,
}: {
  items: readonly PanelItem[];
  tab: string;
  setTab: SelectTab;
}) {
  return (
    <Tabs.Root
      className="detail-tabs"
      value={items.some((item) => item.label === tab) ? tab : items[0]?.label ?? ""}
      onValueChange={(v) => setTab(String(v))}
    >
      <Tabs.List className="tabs" aria-label="Details">
        {items.map(({ label: n }) => {
          const Icon = panelIcons[n];
          return (
            <Tabs.Tab
              key={n}
              value={n}
              aria-label={n}
              nativeButton={false}
              render={<a href={setTab.link(n).href} />}
              onClick={(event) => {
                if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) event.preventBaseUIHandler();
                else event.preventDefault();
              }}
            >
              <Icon size={19} aria-hidden />
              <span className="tab-label" aria-hidden>
                {n}
              </span>
            </Tabs.Tab>
          );
        })}
      </Tabs.List>
      {items.map(({ label: n, content }) => (
        <Tabs.Panel data-panel={n} keepMounted={n === "Settings" || n === "Records"} className="tab-body" value={n} key={n}>
          {content}
        </Tabs.Panel>
      ))}
    </Tabs.Root>
  );
}
export function State({ tone = "gray", attention, children }: { tone?: string; attention?: boolean; children: ReactNode }) {
  return (
    <span className={"state " + tone}>
      {attention && <AlertIcon severity={tone === "red" ? "critical" : "warning"} size={16} />}
      {children}
    </span>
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
export function ListSearch({ label, ...props }: ComponentProps<"input"> & { label: string }) {
  return (
    <label className="source-search">
      <Search />
      <input type="search" aria-label={label} placeholder={label} {...props} />
    </label>
  );
}

function ProfileChoices({ data, profiles }: { data: Data; profiles: { id?: string }[] }) {
  const [search, setSearch] = useState("");
  const term = search.trim().toLowerCase();
  const ids = new Set(profiles.map((p) => p.id));
  const visible = data.profiles.filter((p) => ids.has(p.id) && p.name.toLowerCase().includes(term));
  return <>
    {profiles.length > 10 && <ListSearch label="Search profiles" value={search} onChange={(e) => setSearch(e.target.value)} />}
    <div className="scope-profiles">
      {visible.map((p) => <ProfileLabel key={p.id} id={p.id} data={data} />)}
      {!visible.length && <p>No matching profiles</p>}
    </div>
  </>;
}

export function profileChips(data: Data, profiles: { id?: string }[], label: string) {
  if (!profiles.length) return "No profiles";
  return profiles.length <= 3 ? (
    <span className="chips">{profiles.map((p) => <ProfileLabel key={p.id} id={p.id} data={data} />)}</span>
  ) : (
    <Pop label={label} buttonClass="text-link"
      trigger={<>{profiles.length} profiles <ChevronDown size={14} aria-hidden /></>}>
      <ProfileChoices data={data} profiles={profiles} />
    </Pop>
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
export type FactRow = { label: string; value: ReactNode };

export function FactList({ rows }: { rows: readonly FactRow[] }) {
  return (
    <dl className="facts">
      {rows.map(({ label: name, value }) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{value ?? "—"}</dd>
        </div>
      ))}
    </dl>
  );
}
export function SettingsGroup({
  title,
  summary,
  icon: Icon,
  open,
  children,
}: {
  title: string;
  icon: LucideIcon;
  summary?: ReactNode;
  open?: boolean;
  children: ReactNode;
}) {
  return (
    <details className="section edge-group settings-group" open={open}>
      <summary>
        <Icon size={16} />
        <span className="group-heading">{title}</span>
        <ChevronDown size={15} />
        {summary && <small>{summary}</small>}
      </summary>
      {children}
    </details>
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

export function Section({
  title,
  icon: Icon,
  action,
  children,
}: {
  title: ReactNode;
  icon?: LucideIcon;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="section">
      <div className="section-title">
        <h3>
          {Icon && <Icon size={16} aria-hidden />}
          {title}
        </h3>
        {action}
      </div>
      {children}
    </section>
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

export function Identity({ icon, title, children }: { icon: ReactNode; title?: ReactNode; children: ReactNode }) {
  return (
    <div className="identity">
      {icon}
      <div>
        {title && <h2>{title}</h2>}
        <div className="under">{children}</div>
      </div>
    </div>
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

export const alertTone = { critical: "red", warning: "amber", info: "blue" } as const;

type AlertAppearance = { severity: Alert["severity"]; state?: Alert["state"] };

export function alertColour({ severity, state }: AlertAppearance) {
  return state === "resolved" ? "gray" : alertTone[severity];
}

export function AlertIcon({ severity, state, size }: AlertAppearance & { size?: number }) {
  const Icon = severity === "info" ? Bell : TriangleExclamationPoint;
  return <Icon aria-hidden className={alertColour({ severity, state })} size={size} />;
}

export function AlertLink({ alert, go }: { alert?: Alert; go: Go }) {
  return alert ? (
    <a className="text-link" title={alert.name} {...go.link("alerts", alert.id)}>
      Open alert <ArrowUpRight aria-hidden />
    </a>
  ) : null;
}

export function Note({
  children,
  severity,
  title,
  action,
}: {
  children: ReactNode;
  severity?: "warning" | "critical";
  title?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className={severity ? "note " + alertTone[severity] : "note"}>
      {severity ? <AlertIcon severity={severity} size={16} /> : <Info aria-hidden size={16} />}
      <div>
        {title && (
          <div className="note-heading">
            <strong>{title}</strong>
            {action}
          </div>
        )}
        {children}
      </div>
    </div>
  );
}

export function OfflineNotice({ edge, ctx, children }: { edge: string; ctx: { data: Data; go: Go }; children: ReactNode }) {
  const alert = ctx.data.alerts.find((a) => a.kind === "edge_offline" && a.edge === edge && a.state === "open");
  return (
    <Note severity="critical" title="Gateway offline" action={<AlertLink alert={alert} go={ctx.go} />}>
      <p>{children}</p>
    </Note>
  );
}

function linkType(page: Page) {
  if (page === "unifi") return "Gateway";
  if (page === "clients") return "Client";
  if (page === "queries") return "Query";
  const name = newKind(page);
  return name && name.charAt(0).toUpperCase() + name.slice(1);
}

export function LinkRow({
  go,
  page,
  id,
  search,
  label,
  showType,
  meta = showType ? linkType(page) : undefined,
  icon,
}: {
  go: Go;
  page: Page;
  id?: string;
  search?: string;
  label: ReactNode;
  showType?: boolean;
  meta?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <a className="linkrow" {...go.link(page, id, search)}>
      {icon}
      <span>{label}</span>
      {meta && <small>{meta}</small>}
      <ChevronRight size={14} />
    </a>
  );
}
export { decisionColours };
export const decisionTone = (l: Log) => decisionColours[names[l.decision] ?? ""] ?? "gray";
export function Outcome({ l }: { l: Log }) {
  return <State tone={decisionTone(l)}>{names[l.decision] || l.decision}</State>;
}

type ChartPart = [colour: string, count: number, label: string];
export type ChartPoint = { time: number; end?: number; total: number | null; parts: ChartPart[]; note?: string };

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

function describeChartPoint(p: ChartPoint, unit: string) {
  return [
    interval(p),
    p.total == null ? "Data unavailable" : unit + " " + fmt(p.total),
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
        <div key={`${p.time}-${p.end ?? ""}`} className={"bucket" + (p.total === null ? " missing" : "")}>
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
      {point.total === null ? (
        "Data unavailable"
      ) : (
        <>
          <div>
            {unit}
            <b>{fmt(point.total)}</b>
          </div>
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
  className = "",
  zoom,
}: {
  points: ChartPoint[];
  summary: string;
  unit: string;
  mini?: boolean;
  empty?: string;
  peak?: number;
  className?: string;
  zoom?: { range: TimeSpan; select: (span: TimeSpan) => void };
}) {
  const [hover, setHover] = useState<number | null>(null);
  const [anchor, setAnchor] = useState<number | null>(null);
  const touchStart = useRef(0);
  const max = Math.max(peak ?? 1, ...points.map((p) => p.total ?? 0));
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
          <div key={`${p.time}-${p.end ?? ""}`} className={"bucket" + (p.total === null ? " missing" : "") + (marked ? " marked" : "")}>
            <BarStack peak={max} values={p.parts} />
          </div>
        );
      })}
      {!point && points.every((p) => p.total === 0) && <small className="chart-empty">{emptyText}</small>}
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
        return <span key={i}>{timestamp(pt.time, time(pt.time))}</span>;
      })}
      <span>{timestamp(range.to, range.hours ? "Now" : time(range.to))}</span>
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
              <small className="query-stamp">{timestamp(l.ts)}</small>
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
