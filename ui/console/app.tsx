import { required } from "../demo/required";
import { hasDraft, useDiscardPrompt } from "./drafts";
import { canDuplicate } from "./layers";
import { RecordTitle } from "./title";
import type { Dependency } from "./shared";
import type { DetailProps } from "./inventory";
import { NewEdge } from "./edges";
import { NewProfile, FeedSettings, NewBundle } from "./actions";
import {
  useEffect,
  useEffectEvent,
  useLayoutEffect,
  useState,
  useRef,
  useMemo,
  type FocusEvent as ReactFocusEvent,
  type KeyboardEvent as ReactKeyboardEvent,
  type RefObject,
} from "react";
import { createRoot } from "react-dom/client";
import { Menu } from "@base-ui/react/menu";
import { Dialog } from "@base-ui/react/dialog";
import {
  ArrowLeft,
  ChevronDown,
  Contrast,
  PanelLeftOpen,
  LogOut,
  Moon,
  Plus,
  PanelLeft,
  PanelLeftClose,
  Rows3,
  Sun,
  X,
  RotateCcw,
  Check,
  Command,
  Search,
} from "lucide-react";
import { catalogPages, type Area, isArea, newKind } from "./catalog";
import { CatalogEditor } from "./manage";
import { LanCA, Backup } from "./recovery";
import { BrowserIntegration } from "./browser";
import { CoverageDetails, IdsIntegration } from "./ids";
import { SystemStatus } from "./status";
import { fieldPath, settingIndex, revealSetting, type SettingHit } from "./setting-search";
import { SystemSettings, settingsSections } from "./settings";
import { Settings2 } from "lucide-react";
import { icons } from "./icons";
import { Brand } from "./art";
import { Details } from "./details";
import { Collection, type ListFilters } from "./collections";
import { filterKinds } from "./table";
import { Overview } from "./overview";
import { pages, session, recent, preset, type TimeSpan, type Data, type Page, type List, type Go, type LinkProps, type SelectTab } from "./model";
import { readQueryWindow, TimePicker, writeQueryWindow } from "./period";
import { DeviceLabel, ProfileLabel, FeedIcon, AlertIcon, Toggle } from "./shared";
import { Administration, Diagnostics } from "./administration";
import "./styles.css";

const groups: [string, Page[]][] = [
  ["Workspace", ["overview", "queries", "alerts"]],
  ["Network", ["clients", "unifi", "networks"]],
  ["Protection", ["profiles", "feeds", "bundles"]],
];
const titles = {
  ...catalogPages,
  clients: "Client details",
  unifi: "Device details",
  networks: "Network details",
  queries: "Query details",
  alerts: "Alert details",
  profiles: "Profile details",
  feeds: "Feed details",
  bundles: "Bundle details",
};
const activityPages: Page[] = ["overview", "clients", "unifi", "profiles", "queries", "lookups"];
const phoneLinks: Page[] = ["overview", "queries", "alerts", "clients", "unifi"];
const moreLinks = groups.flatMap(([, items]) => items).filter((p) => !phoneLinks.includes(p));
const sections: [string, Page[]][] = [
  ["Protection", ["providers", "lookups", "browser", "ids"]],
  ["DNS", ["upstreams", "groups", "zones", "stores", "ca"]],
  ["System", ["health", "diagnostics", "settings", "admin", "backup", "proxies", "secrets", "queues"]],
];
const modes = new Map([
  ["settings", "Settings"],
  ["activity", "Activity"],
  ["performance", "Performance"],
  ["records", "Records"],
  ["coverage", "Coverage"],
  ["files", "Files"],
  ["timeline", "Timeline"],
  ["evidence", "Recorded evidence"],
  ["history", "History"],
  ["assignments", "Assignments"],
]);
const tabPaths = new Map([...modes].map(([path, label]) => [label, path]));
type Route = {
  page: Page;
  id?: string;
  search: string;
  filters?: ListFilters;
  from?: string;
  field?: string;
  tab?: string;
  overrides?: boolean;
  create?: boolean;
};
// Links from a chart or an inspector and filters chosen in Queries share one route state.
function queryScope(search: string, filters: ListFilters = {}) {
  if (search.startsWith("decisions:")) return { search: "", filters: { ...filters, decision: search.slice(10).split(",") } };
  if (search.startsWith("device:")) return { search: "", filters: { ...filters, device: [search.slice(7)] } };
  if (search.startsWith("profile:")) return { search: "", filters: { ...filters, profile: [search.slice(8)] } };
  if (search.startsWith("trial:")) return { search: "", filters: { ...filters, trial: [search.slice(6)] } };
  return { search, filters };
}
function routeField(page: string, standalone: boolean, second?: string, third?: string, fourth?: string) {
  if (standalone) return second;
  if (page === "settings") return third;
  return third === "settings" ? fourth : undefined;
}

function readRouteFilters(params: URLSearchParams) {
  const filters: ListFilters = {};
  for (const key of [...filterKinds, "quick", "decision"] as const) {
    if (params.has(key)) filters[key] = params.getAll(key);
  }
  return filters;
}

function readRoute(): Route {
  const [path = "", query] = window.location.hash.slice(1).split("?");
  const [first = "", second, third, fourth] = path.split("/");
  const page = first === "new" ? second ?? "" : first;
  const create = !!newKind(page) && (first === "new" || third === "duplicate");
  const standalone = page === "admin" || page === "ca";
  const field = routeField(page, standalone, second, third, fourth);
  const params = new URLSearchParams(query);
  const search = params.get("q") || "";
  const filters = readRouteFilters(params);
  return {
    page: Object.hasOwn(pages, page) ? (page as Page) : "clients",
    id: create || standalone ? undefined : second,
    tab: modes.get(third ?? ""),
    field,
    overrides: params.has("overrides"),
    ...(page === "queries" ? queryScope(search, filters) : { search, filters }),
    from: create && third === "duplicate" ? second : undefined,
    create,
  };
}
function routePathSegments(route: Route, mode?: string) {
  if (!route.create) return [route.page, route.id, mode, route.field];
  return route.from ? [route.page, route.from, "duplicate"] : ["new", route.page];
}
function pathOf(route: Route, period: TimeSpan, zoom?: TimeSpan) {
  const { filters, page, search, tab, overrides, create } = route;
  const params = new URLSearchParams();
  if (overrides) params.set("overrides", "1");
  if (search) params.set("q", search);
  for (const [kind, selected] of Object.entries(filters ?? {})) {
    for (const value of selected) params.append(kind, value);
  }
  if (page === "queries" || (!create && (zoom || period.hours !== 24) && activityPages.includes(page))) {
    writeQueryWindow(params, period, zoom);
  }
  const mode = tab && tabPaths.get(tab);
  const path = routePathSegments(route, mode);
  return "#" + path.filter(Boolean).join("/") + (params.size ? "?" + params.toString() : "");
}
// Let the browser handle new tabs, new windows and the link context menu.
function link(href: string, activate: () => void): LinkProps {
  return {
    href,
    onClick(event) {
      if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      activate();
    },
  };
}

type FinderResult = {
  page: Page;
  name: string;
  id?: string;
  search?: string;
  rule?: number;
  field?: string;
  setting?: SettingHit;
};

const FINDER_INVENTORY_PAGES = [
  "clients",
  "unifi",
  "networks",
  "profiles",
  "feeds",
  "bundles",
  "alerts",
  ...(Object.keys(catalogPages) as Area[]),
] as const;

function pageMatchesFinder(page: string, name: string, needle: string) {
  if (name.toLowerCase().includes(needle)) return true;
  if (page === "admin") return "password session instance identity".includes(needle);
  if (page === "diagnostics") return "logs".includes(needle);
  if (page === "ids") return "suricata rules".includes(needle);
  if (page === "browser") {
    return ["browser lists", "browser extension", "brave", "firefox"].some((alias) => alias.includes(needle));
  }
  return false;
}

function finderItemFields(item: Data[(typeof FINDER_INVENTORY_PAGES)[number]][number]) {
  const fields = [item.name.replaceAll("[.]", "."), item.id];
  if ("dns_name" in item && item.dns_name) fields.push(item.dns_name);
  if ("mac" in item) fields.push(item.mac, ...(item.ips ?? []));
  if ("hostname" in item && item.hostname) fields.push(item.hostname);
  if ("subnets" in item) fields.push(...(item.subnets ?? []));
  return fields;
}

function collectInventoryFinderResults(
  data: Data,
  needle: string,
  uuid: string | undefined,
  term: string,
  results: FinderResult[],
) {
  for (const page of FINDER_INVENTORY_PAGES) {
    const first = results.length;
    for (const item of data[page]) {
      const fields = finderItemFields(item);
      if (uuid && item.id.toLowerCase().replaceAll("-", "") === uuid) {
        results.unshift({ page, id: item.id, name: item.name });
      } else if (fields.join(" ").toLowerCase().includes(needle)) {
        results.push({ page, id: item.id, name: item.name });
      }
    }
    if (!uuid && results.length - first > 5) {
      const matches = results.splice(first);
      matches.sort((a, b) => Number(b.name.toLowerCase() === needle) - Number(a.name.toLowerCase() === needle));
      results.push(...matches.slice(0, 5), { page, name: "Show matches in " + pages[page], search: term.trim() });
    }
  }
}

function collectChosenTargetResults(chosen: SettingHit, object: string) {
  const query = object.trim().toLowerCase();
  const results: FinderResult[] = [];
  for (const item of chosen.targets ?? []) {
    if (item.name.toLowerCase().includes(query)) {
      results.push({ page: chosen.page, id: item.id, name: item.name, field: chosen.field });
    }
  }
  return results;
}

function collectUuidLookupResults(data: Data, uuid: string, results: FinderResult[]) {
  for (const { id, name, effectiveRules } of data.lookups) {
    const index = effectiveRules.findIndex((rule) => rule.id === uuid);
    if (index >= 0) results.unshift({ page: "lookups", id, name, rule: index + 1 });
  }
}

function collectSettingAndQueryResults(params: {
  data: Data;
  settings: SettingHit[];
  range: TimeSpan;
  needle: string;
  uuid?: string;
  term: string;
  results: FinderResult[];
}) {
  const { data, settings, range, needle, uuid, term, results } = params;
  const words = needle.replaceAll("-", " ");
  for (const hit of settings) {
    if ([hit.name, hit.aliases].some((text) => text?.toLowerCase().replaceAll("-", " ").includes(words))) {
      results.push({ ...hit, setting: hit.targets ? hit : undefined });
    }
  }
  if (!uuid) results.sort((a, b) => Number(b.name.toLowerCase() === needle) - Number(a.name.toLowerCase() === needle));
  // Keep Enter on a direct inventory hit, and keep the query action visible for broad matches.
  results.splice(results.length ? 1 : 0, 0, {
    page: "queries",
    name: `Search Queries for “${term.trim()}”`,
    search: term.trim(),
  });
  const domains = new Set(recent(data.queries, range).map((q) => q.qname));
  for (const name of domains) {
    if (name.toLowerCase() !== needle && name.toLowerCase().includes(needle)) {
      results.push({ page: "queries", name, search: name });
    }
  }
}

function collectFinderResults(params: {
  data: Data;
  settings: SettingHit[];
  range: TimeSpan;
  chosen?: SettingHit;
  object: string;
  term: string;
}) {
  const { data, settings, range, chosen, object, term } = params;
  if (chosen) return collectChosenTargetResults(chosen, object);
  const results: FinderResult[] = [];
  const needle = term.trim().toLowerCase().replaceAll("[.]", ".");
  for (const [page, name] of Object.entries(pages)) {
    if (pageMatchesFinder(page, name, needle)) results.push({ page: page as Page, name });
  }
  if (!needle) return results;
  const compact = needle.replaceAll("-", "");
  const uuid = /^[a-f0-9]{32}$/.test(compact) ? compact : undefined;
  for (const { id, name } of settingsSections) {
    if (name.toLowerCase().includes(needle)) results.push({ page: "settings", id, name });
  }
  collectInventoryFinderResults(data, needle, uuid, term, results);
  if (uuid) collectUuidLookupResults(data, uuid, results);
  collectSettingAndQueryResults({ data, settings, range, needle, uuid, term, results });
  return results;
}

function finderResultDetail(item: FinderResult, range: TimeSpan) {
  if (item.rule) return `Verdict rule ${item.rule}`;
  if (item.field) return pages[item.page];
  if (item.search && item.page === "queries") return range.hours ? `Last ${range.hours}h` : "Custom";
  if (item.id) return pages[item.page];
  return item.search ? "Filter" : "Page";
}

function finderResultIcon(
  page: Page,
  feed: Data["feeds"][number] | undefined,
  alert: Data["alerts"][number] | undefined,
) {
  if (feed) return <FeedIcon feed={feed} />;
  if (alert) return <AlertIcon severity={alert.severity} state={alert.state} size={16} />;
  const Icon = icons[page];
  return <Icon size={16} />;
}

function finderResultLabel(page: Page, id: string | undefined, name: string, data: Data) {
  if (page === "profiles" && id) return <ProfileLabel data={data} id={id} />;
  return <span>{page === "queries" ? data.display(name) : name}</span>;
}

function FinderResultRow({
  item,
  data,
  range,
  term,
  chosen,
  go,
  selectSetting,
  onKeyDown,
}: {
  item: FinderResult;
  data: Data;
  range: TimeSpan;
  term: string;
  chosen?: SettingHit;
  go: Go;
  selectSetting: (hit: SettingHit) => void;
  onKeyDown: (e: ReactKeyboardEvent<HTMLElement>) => void;
}) {
  const { page, name, id, search, rule, field, setting } = item;
  const Icon = icons[page];
  if (setting) {
    return (
      <button type="button" onKeyDown={onKeyDown} onClick={() => selectSetting(setting)}>
        <Icon size={16} /><span>{name}</span><small>{pages[page]} ›</small>
      </button>
    );
  }
  const feed = page === "feeds" && id ? data.feeds.find((f) => f.id === id) : undefined;
  const alert = page === "alerts" && id ? data.alerts.find((a) => a.id === id) : undefined;
  const device = id && (page === "clients" || page === "unifi") ? data[page].find((d) => d.id === id) : undefined;
  const linkProps = go.link(page, id, search, rule || chosen ? "Settings" : undefined, field && fieldPath(field));
  return (
    <a
      className={search && search === term.trim() ? "query-action" : undefined}
      href={linkProps.href}
      onClick={linkProps.onClick}
      onKeyDown={onKeyDown}
    >
      {device ? (
        <DeviceLabel device={device} />
      ) : (
        <>
          {finderResultIcon(page, feed, alert)}
          {finderResultLabel(page, id, name, data)}
        </>
      )}
      <small>{finderResultDetail(item, range)}</small>
    </a>
  );
}

function Finder({ data, range, go, close }: { data: Data; range: TimeSpan; go: Go; close: () => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [term, setTerm] = useState("");
  const settings = useMemo(() => settingIndex(data), [data]);
  const [chosen, choose] = useState<SettingHit>();
  const [object, setObject] = useState("");
  const results = collectFinderResults({ data, settings, range, chosen, object, term });
  function selectSetting(hit?: SettingHit) {
    choose(hit);
    setObject("");
    input.current?.focus();
    input.current?.parentElement?.nextElementSibling?.scrollTo(0, 0);
  }
  function onMatchKeyDown(e: ReactKeyboardEvent<HTMLElement>) {
    const t = e.currentTarget;
    if (e.key === "ArrowUp" || e.key === "ArrowDown") e.preventDefault();
    if (e.key === "ArrowDown") (t.nextElementSibling as HTMLElement | null)?.focus();
    if (e.key === "ArrowUp") {
      const prev = t.previousElementSibling;
      (prev?.matches("a,button") ? (prev as HTMLElement) : input.current)?.focus();
    }
  }
  return (
    <Dialog.Root
      open
      onOpenChange={(value) => {
        if (!value) close();
      }}
    >
      <Dialog.Portal>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup className="finder popup" initialFocus={input}>
          <Dialog.Title className="sr">Search Picket</Dialog.Title>
          <div className="find-input">
            {chosen ? <button type="button" className="icon" aria-label="Back to search" onClick={() => selectSetting()}>
              <ArrowLeft size={18} />
            </button> : <Search size={19} />}
            <input
              ref={input}
              aria-label="Search everywhere"
              placeholder={chosen ? "Search " + pages[chosen.page].toLowerCase() : "Search pages, settings, devices and queries"}
              value={chosen ? object : term}
              onChange={(e) => (chosen ? setObject : setTerm)(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  e.currentTarget.parentElement?.nextElementSibling?.querySelector<HTMLElement>("a,button")?.click();
                }
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  e.currentTarget.parentElement?.nextElementSibling?.querySelector<HTMLElement>("a,button")?.focus();
                }
              }}
            />
            <Dialog.Close className="icon" aria-label="Close search">
              <X />
            </Dialog.Close>
          </div>
          <div className="matches">
            {chosen && <div className="setting-context">{chosen.name} · {pages[chosen.page]}</div>}
            {chosen && !results.length && <p>No matching records.</p>}
            {results.map((item) => (
              <FinderResultRow
                key={item.setting ? item.page + ":" + item.name : JSON.stringify([item.page, item.id, item.name, item.field, item.search])}
                item={item}
                data={data}
                range={range}
                term={term}
                chosen={chosen}
                go={go}
                selectSetting={selectSetting}
                onKeyDown={onMatchKeyDown}
              />
            ))}
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
function isManagement(page: Page) {
  return sections.some(([, items]) => items.includes(page));
}
function hasTable(page: Page): page is List {
  return Object.hasOwn(titles, page);
}
function confirmLeavingRoot() {
  return window.confirm("Leave without downloading the replacement root? Devices still need it to trust the new certificates.");
}
function navigationIndex(state: unknown) {
  if (state && typeof state === "object" && "picketIndex" in state && typeof state.picketIndex === "number")
    return state.picketIndex;
}

// The offline console has one simulated account. Production preferences belong to the signed-in user.
const themeKey = "picket.demo.admin.theme";
type Theme = "dark" | "light";
function resolveConsoleTheme(signedOut: boolean, choice: Theme | null, dark: boolean): Theme {
  if (!signedOut && choice) return choice;
  return dark ? "dark" : "light";
}

function useConsoleTheme(signedOut: boolean) {
  const [media] = useState(() => matchMedia("(prefers-color-scheme: dark)"));
  const [dark, setDark] = useState(media.matches);
  const [choice, setChoice] = useState<Theme | null>(() => {
    try {
      const value = localStorage.getItem(themeKey);
      return value === "dark" || value === "light" ? value : null;
    } catch {
      return null;
    }
  });
  useEffect(() => {
    const update = () => setDark(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, [media]);
  const theme = resolveConsoleTheme(signedOut, choice, dark);
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);
  function saveTheme(value: Theme | null) {
    setChoice(value);
    try {
      if (value) localStorage.setItem(themeKey, value);
      else localStorage.removeItem(themeKey);
    } catch {
      // Storage can be disabled for local files. Keep the choice for this session.
    }
  }
  return { theme, choice, saveTheme };
}

function SignedOutScreen({ onSignIn }: { onSignIn: () => void }) {
  const buttonRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    buttonRef.current?.focus();
  }, []);
  return (
    <main className="console signed-out">
      <section>
        <Brand />
        <h1>Logged out of Picket</h1>
        <p>This is a local demo. No password is required.</p>
        <button ref={buttonRef} className="primary full" onClick={onSignIn}>
          Log back in as Admin
        </button>
      </section>
    </main>
  );
}

function initialConsoleRoute(data: Data): Route {
  if (window.location.hash) return readRoute();
  return {
    page: "clients",
    id: window.innerWidth >= 720 ? data.clients.find((d) => d.name === "Family tablet")?.id : undefined,
    search: "",
  };
}

function resolveInspectorHeading(found: Data[List][number] | undefined, list: List, inspectorTitle: string, data: Data) {
  if (!found || !("name" in found) || list === "alerts") return inspectorTitle;
  return list === "queries" ? data.display(found.name) : found.name;
}

function themeButtonTitle(choice: Theme | null, theme: Theme) {
  if (choice === "light") return "Light theme";
  if (choice === "dark") return "Dark theme";
  return "Auto · " + (theme === "dark" ? "Dark" : "Light");
}

function themeButtonIcon(choice: Theme | null) {
  if (choice === "light") return <Sun />;
  if (choice === "dark") return <Moon />;
  return <Contrast />;
}

function tryInspectorShiftTab(
  e: KeyboardEvent,
  target: HTMLElement,
  panel: HTMLElement | null,
  panelOpener: () => HTMLElement | null,
) {
  if (e.key !== "Tab" || !e.shiftKey || panel?.querySelector("button") !== target) return;
  const opener = panelOpener();
  if (opener && opener.getBoundingClientRect().left < panel.getBoundingClientRect().left) {
    e.preventDefault();
    opener.focus();
  }
}

function isFinderShortcut(e: KeyboardEvent, typing: boolean) {
  return ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") || (e.key === "/" && !typing);
}

function handleAppKeydown(
  e: KeyboardEvent,
  handlers: {
    panel: HTMLElement | null;
    panelOpener: () => HTMLElement | null;
    openFinder: () => void;
    guard: (fn: () => void) => void;
    selected: boolean;
    dismiss: () => void;
    found: boolean;
    cycle: (step: number) => void;
  },
) {
  const target = e.target as HTMLElement;
  if (e.defaultPrevented || document.querySelector("[role=dialog],.floating") || target.closest(".floating,[role=dialog]")) {
    return;
  }
  // The inspector overlays the table. Shift+Tab from its first control should
  // return to the selected row without visiting the pager underneath it.
  tryInspectorShiftTab(e, target, handlers.panel, handlers.panelOpener);
  const typing = target.matches("input,textarea");
  if (isFinderShortcut(e, typing)) {
    e.preventDefault();
    handlers.openFinder();
    return;
  }
  if (e.key === "Escape") {
    const form = target.closest<HTMLFormElement>("form[data-unsaved]");
    if (form) handlers.guard(() => form.reset());
    else if (handlers.selected) handlers.dismiss();
    return;
  }
  if (typing || target.closest("[role=tab],.inline-edit")) return;
  if (handlers.found && !handlers.panel?.querySelector(".inline-footer") && ["ArrowDown", "ArrowUp"].includes(e.key)) {
    e.preventDefault();
    handlers.cycle(e.key === "ArrowUp" ? -1 : 1);
  }
}

function handleWorkspaceFocusCapture(e: ReactFocusEvent<HTMLElement>, aside: HTMLElement | null) {
  if (!aside || !e.target.matches(":focus-visible")) return;
  const edge = aside.getBoundingClientRect().left;
  if (e.target.getBoundingClientRect().left < edge) return;
  const backwards =
    e.relatedTarget instanceof Node &&
    (e.target.compareDocumentPosition(e.relatedTarget) & Node.DOCUMENT_POSITION_FOLLOWING);
  if (backwards) {
    const controls = e.currentTarget.querySelectorAll<HTMLElement>("button:enabled, a[href], [tabindex='0']");
    const previous = Array.from(controls).findLast((el) =>
      (el.compareDocumentPosition(e.target) & Node.DOCUMENT_POSITION_FOLLOWING) &&
      el.offsetWidth && el.getBoundingClientRect().left < edge,
    );
    if (previous) {
      previous.focus();
      return;
    }
  }
  aside.querySelector<HTMLButtonElement>('[aria-label="Close details"]')?.focus();
}

function TopHeader({
  go,
  rail,
  setRail,
  openFinder,
  choice,
  theme,
  saveTheme,
  data,
  compact,
  setCompact,
  onResetDemo,
  onSignOut,
}: {
  go: Go;
  rail: boolean;
  setRail: (next: boolean) => void;
  openFinder: () => void;
  choice: Theme | null;
  theme: Theme;
  saveTheme: (value: Theme | null) => void;
  data: Data;
  compact: boolean;
  setCompact: (next: boolean) => void;
  onResetDemo: () => void;
  onSignOut: () => void;
}) {
  return (
    <header className="top">
      <a className="brand" {...go.link("overview")}>
        <Brand />
        Picket
      </a>
      <button
        className="icon collapse"
        title="Toggle navigation"
        aria-label="Toggle navigation"
        aria-expanded={!rail}
        onClick={() => setRail(!rail)}
      >
        {rail ? <PanelLeft /> : <PanelLeftClose />}
      </button>
      <div className="separator" />
      <button className="global" onClick={openFinder} aria-label="Search Picket">
        <Search />
        <span>Search Picket</span>
        <kbd>{navigator.userAgent.includes("Macintosh") ? <Command /> : "Ctrl"} K</kbd>
      </button>
      <div className="top-actions">
        <span className="demo" title="Offline sample data. Reload to reset edits.">
          Demo
        </span>
        <div className="separator" />
        <Menu.Root modal={false}>
          <Menu.Trigger className="icon" aria-label="Switch theme" title={themeButtonTitle(choice, theme)}>
            {themeButtonIcon(choice)}
          </Menu.Trigger>
          <Menu.Portal>
            <Menu.Positioner className="floating" align="end" sideOffset={8} collisionPadding={8}>
              <Menu.Popup className="popup theme-menu" aria-label="Theme">
                <Menu.RadioGroup value={choice ?? "auto"} onValueChange={(next: Theme | "auto") => saveTheme(next === "auto" ? null : next)}>
                  {([["light", Sun, "Light"], ["dark", Moon, "Dark"], ["auto", Contrast, "Auto"]] as const).map(([value, Icon, label]) => (
                    <Menu.RadioItem key={value} value={value} className="option" closeOnClick>
                      <Icon size={16} />{label}
                      <Menu.RadioItemIndicator><Check size={15} /></Menu.RadioItemIndicator>
                    </Menu.RadioItem>
                  ))}
                </Menu.RadioGroup>
              </Menu.Popup>
            </Menu.Positioner>
          </Menu.Portal>
        </Menu.Root>
        <Menu.Root modal={false}>
          <Menu.Trigger className="avatar" aria-label="Account menu" title="Admin">
            A
          </Menu.Trigger>
          <Menu.Portal>
            <Menu.Positioner className="floating" align="end" sideOffset={8} collisionPadding={8}>
              <Menu.Popup className="popup account-menu">
                <Menu.Group>
                  <Menu.GroupLabel className="account-label">
                    <strong>Admin</strong>
                    <small>Picket v{data.version}</small>
                  </Menu.GroupLabel>
                  <Menu.CheckboxItem className="option" checked={compact} onCheckedChange={setCompact}>
                    <Rows3 size={16} />
                    Compact rows
                    <span className="switch" data-checked={compact || undefined} aria-hidden="true">
                      <span />
                    </span>
                  </Menu.CheckboxItem>
                  <Menu.LinkItem className="option" {...go.link("admin")}>
                    <icons.admin size={16} /> Administration
                  </Menu.LinkItem>
                  <Menu.Item className="option" onClick={onResetDemo}>
                    <RotateCcw size={16} />
                    Reset demo data
                  </Menu.Item>
                  <Menu.Item className="option" onClick={onSignOut}>
                    <LogOut size={16} />
                    Log out
                  </Menu.Item>
                </Menu.Group>
              </Menu.Popup>
            </Menu.Positioner>
          </Menu.Portal>
        </Menu.Root>
      </div>
    </header>
  );
}

function ConsoleNavigation({
  page,
  active,
  go,
  inManagement,
  showManage,
  manageMode,
  setManageMode,
  manageNav,
  mobileNav,
  setMobileNav,
}: {
  page: Page;
  active: number;
  go: Go;
  inManagement: boolean;
  showManage: boolean;
  manageMode?: "labels" | "icons" | "hidden";
  setManageMode: (next?: "labels" | "icons" | "hidden") => void;
  manageNav: RefObject<HTMLElement | null>;
  mobileNav: boolean;
  setMobileNav: (open: boolean) => void;
}) {
  function phoneSections(entries: [string, Page[]][]) {
    return entries.map(([group, items]) => (
      <section key={group}>
        <h3 className="menu-group-title">{group}</h3>
        {items.map((p) => {
          const Icon = icons[p];
          return (
            <a key={p} className="option" aria-current={page === p ? "page" : undefined} {...go.link(p)}>
              <Icon size={17} />
              {pages[p]}
            </a>
          );
        })}
      </section>
    ));
  }
  function navItem(p: Page) {
    const Icon = icons[p];
    const label = p === "alerts" ? `Alerts, ${active} open` : pages[p];
    return (
      <a
        className={phoneLinks.includes(p) ? "navlink" : "navlink overflow-link"}
        key={p}
        {...go.link(p)}
        title={label}
        aria-label={label}
        aria-current={p === page ? "page" : undefined}
      >
        <Icon />
        <span>{pages[p]}</span>
        {p === "alerts" && active > 0 && <b>{active}</b>}
      </a>
    );
  }
  function navigation(entries: [string, Page[]][]) {
    return entries.map(([name, items]) => (
      <div key={name} className="nav-group">
        <h3>{name}</h3>
        {items.map(navItem)}
      </div>
    ));
  }
  return (
    <>
      <nav className="sidebar" aria-label="Main navigation">
        {navigation(groups)}
        <button
          className="navlink manage-link overflow-link"
          title="Manage"
          aria-label="Manage"
          aria-expanded={showManage}
          aria-controls={showManage ? "management" : undefined}
          aria-current={inManagement ? "location" : undefined}
          onClick={() => setManageMode(showManage ? "hidden" : "labels")}
        >
          <Settings2 />
          <span>Manage</span>
        </button>
        <Dialog.Root open={mobileNav} onOpenChange={setMobileNav}>
          <Dialog.Trigger className={"nav-more" + (!phoneLinks.includes(page) ? " current" : "")}>
            More <ChevronDown size={14} />
          </Dialog.Trigger>
          <Dialog.Portal>
            <Dialog.Popup className="mobile-nav">
              <div className="mobile-nav-heading">
                <Dialog.Title>Navigation</Dialog.Title>
                <Dialog.Close className="icon" aria-label="Close navigation">
                  <X size={19} />
                </Dialog.Close>
              </div>
              <nav className="manage-menu" aria-label="More pages">
                {phoneSections([["Workspace", moreLinks], ...sections])}
              </nav>
            </Dialog.Popup>
          </Dialog.Portal>
        </Dialog.Root>
      </nav>
      {showManage && (
        <nav ref={manageNav} id="management" aria-label="Manage" className={"manage-nav " + (manageMode ?? "auto")}>
          <div className="manage-heading">
            <strong>Manage</strong>
            <button
              className="icon shrink-nav"
              aria-label="Collapse Manage"
              title="Collapse Manage"
              onClick={() => setManageMode("icons")}
            >
              <PanelLeftClose size={16} />
            </button>
            <button
              className="icon expand-nav"
              aria-label="Expand Manage"
              title="Expand Manage"
              onClick={() => setManageMode("labels")}
            >
              <PanelLeftOpen size={16} />
            </button>
          </div>
          <div className="manage-groups">{navigation(sections)}</div>
        </nav>
      )}
    </>
  );
}

function WorkspacePageContent({
  page,
  id,
  search,
  filters,
  reset,
  searchRun,
  ctx,
  period,
  zoom,
  range,
  following,
  setFollow,
  setZoom,
  rowRoute,
  selectRow,
  navigate,
  route,
  setIds,
}: {
  page: Page;
  id?: string;
  search: string;
  filters?: ListFilters;
  reset: number;
  searchRun: number;
  ctx: Omit<DetailProps, "nameDraft">;
  period: TimeSpan;
  zoom?: TimeSpan;
  range: TimeSpan;
  following: boolean;
  setFollow: (next: boolean) => void;
  setZoom: (next?: TimeSpan) => void;
  rowRoute: (nextId: string) => Route;
  selectRow: (nextId: string) => void;
  navigate: (next: Route, replace?: boolean) => void;
  route: Route;
  setIds: (ids: string[]) => void;
}) {
  const { data, demo, go } = ctx;
  switch (page) {
    case "settings":
      return <SystemSettings key={reset} ctx={ctx} section={id} />;
    case "ca":
      return <LanCA key={reset} ctx={ctx} />;
    case "backup":
      return <Backup data={data} />;
    case "browser":
      return <BrowserIntegration data={data} />;
    case "admin":
      return <Administration key={reset} ctx={ctx} />;
    case "diagnostics":
      return <Diagnostics key={[reset, id, search].join("-")} ctx={ctx} source={id} search={search} />;
    case "ids":
      return <IdsIntegration id={id} {...ctx} />;
    case "health":
      return <SystemStatus demo={demo} data={data} />;
    case "overview":
      return <Overview data={data} range={range} go={go} />;
    default:
      return (
        <Collection
          key={searchRun}
          rowLink={(rowId) => link(pathOf(rowRoute(rowId), period, zoom), () => selectRow(rowId))}
          page={page}
          data={data}
          range={range}
          following={following}
          pause={() => setFollow(false)}
          onZoom={setZoom}
          zoomed={!!zoom}
          id={id}
          select={(rowId) => (rowId ? selectRow(rowId) : navigate({ page, search, filters }))}
          search={search}
          filters={filters}
          updateScope={(nextSearch, nextFilters) => navigate({ ...route, search: nextSearch, filters: nextFilters }, true)}
          order={setIds}
        />
      );
  }
}

function dismissDestination(
  coverage: boolean,
  route: Route,
  copyFromId?: string,
): Route {
  const { page, id, search, filters } = route;
  if (coverage) return { page, id, search };
  if (copyFromId) return { page, search, filters, id: copyFromId, tab: "Settings" };
  return { page, search, filters };
}

function PageHeading({
  page,
  data,
  createTitle,
  kind,
  createLink,
  following,
  id,
  search,
  filters,
  range,
  showClock,
  navigate,
  setWindow,
  setFollow,
}: {
  page: Page;
  data: Data;
  createTitle: string;
  kind?: string;
  createLink: LinkProps;
  following: boolean;
  id?: string;
  search: string;
  filters?: ListFilters;
  range: TimeSpan;
  showClock: boolean;
  navigate: (next: Route) => void;
  setWindow: (next: { period: TimeSpan; zoom?: TimeSpan }) => void;
  setFollow: (next: boolean) => void;
}) {
  if (page === "settings") return null;
  return (
    <div className="page-heading">
      <h1>{pages[page]}</h1>
      {hasTable(page) && page !== "queries" && <span className="counter">{data[page].length}</span>}
      {createTitle && (
        <a className="action secondary" aria-label={createTitle} title={createTitle} {...createLink}>
          <Plus /> <span>New<span className="kind"> {kind}</span></span>
        </a>
      )}
      {page === "queries" && (
        <Toggle
          label="Follow"
          value={following}
          onChange={(on) => {
            if (on) {
              if (id) navigate({ page, search, filters });
              setWindow({ period: preset(range.hours ?? 24, Date.now()) });
            }
            setFollow(on);
          }}
        />
      )}
      {showClock && (
        <TimePicker
          range={range}
          apply={(next) => {
            setFollow(false);
            setWindow({ period: next });
          }}
        />
      )}
    </div>
  );
}

function resolveRouteView(route: Route, data: Data) {
  const { page, id, create } = route;
  const tab = route.tab || "Overview";
  const list = page as List;
  const isList = hasTable(page);
  const found = isList && id ? data[page].find((d) => d.id === id) : undefined;
  const coverage = page === "ids" && tab === "Coverage" && !!id;
  const inspectorTitle = coverage ? "Suricata coverage" : titles[list];
  const kind = newKind(page);
  const copyFrom =
    create && route.from && canDuplicate(page)
      ? data[page].find((p) => p.id === route.from && !("owner" in p && p.owner))
      : undefined;
  const createTitle = kind ? "New " + kind : "";
  return {
    tab,
    list,
    isList,
    found,
    coverage,
    selected: !!found || !!create || coverage,
    inspectorPage: coverage ? ("ids" as const) : list,
    inspectorTitle,
    kind,
    createTitle,
    copyFrom,
    draftTitle: copyFrom && kind ? "Duplicate " + kind : createTitle,
    heading: resolveInspectorHeading(found, list, inspectorTitle, data),
  };
}

function useRailState() {
  const [desktopRail, setDesktopRail] = useState(false);
  const [tabletRail, setTabletRail] = useState(true);
  const [narrow, setNarrow] = useState(() => matchMedia("(max-width: 1160px)").matches);
  useEffect(() => {
    const media = matchMedia("(max-width: 1160px)");
    const resize = () => setNarrow(media.matches);
    media.addEventListener("change", resize);
    return () => media.removeEventListener("change", resize);
  }, []);
  return narrow ? ([tabletRail, setTabletRail] as const) : ([desktopRail, setDesktopRail] as const);
}

function initialQueryWindow(page: Page) {
  return activityPages.includes(page) ? readQueryWindow() : { period: preset(24) };
}

function consoleClassName(rail: boolean, compact: boolean, selected: boolean) {
  return ["console", rail ? "rail" : "", compact ? "compact" : "", selected ? "inspecting" : ""].join(" ");
}

function inspectorKeyFor(page: Page, id: string | undefined, from: string | undefined, reset: number, data: Data) {
  const generation = page === "unifi" && data.edges.find((e) => e.gatewayId === id)?.connection?.controller.generation;
  return `${page}:${id}:${from}:${reset}:${generation}`;
}

function App() {
  const healthSource = useState("e-home");
  const [finder, setFinder] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);
  const [searchRun, startSearch] = useState(0);
  const [signedOut, setSignedOut] = useState(false);
  const [demo, setDemo] = useState(session);
  const [data, refresh] = useState(() => demo.read());
  useEffect(() => {
    // Only refresh while a pending demo action can change the visible result.
    const next = demo.nextChange();
    if (next === undefined) return;
    const timer = setTimeout(() => refresh(demo.read()), Math.max(0, next - Date.now()) + 50);
    return () => clearTimeout(timer);
  }, [demo, data]);
  const [route, setRoute] = useState<Route>(() => initialConsoleRoute(data));
  const { page, id, search, create } = route;
  const { theme, choice, saveTheme } = useConsoleTheme(signedOut);
  const inManagement = isManagement(page);
  const [manageMode, setManageMode] = useState<"labels" | "icons" | "hidden">();
  const showManage = manageMode ? manageMode !== "hidden" : inManagement;
  const [rail, setRail] = useRailState();
  const manageNav = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    if (showManage) manageNav.current?.querySelector('[aria-current="page"]')?.scrollIntoView({ block: "nearest" });
  }, [page, showManage, manageMode]);
  const [compact, setCompact] = useState(false);

  const [{ period, zoom }, setWindow] = useState<{ period: TimeSpan; zoom?: TimeSpan }>(() => initialQueryWindow(page));
  const setZoom = (nextZoom?: TimeSpan) => setWindow({ period, zoom: nextZoom });
  const currentPath = pathOf(route, period, zoom);
  // A cancelled traversal must return to the existing entry. Pushing a new
  // one here would discard every entry ahead of the attempted destination.
  const historyIndex = useRef<number>(0);
  useLayoutEffect(() => {
    if (window.self !== window.top) return;
    historyIndex.current = navigationIndex(history.state) ?? 0;
    history.replaceState({ picketIndex: historyIndex.current }, "");
  }, []);
  useLayoutEffect(() => {
    if (activityPages.includes(page) && window.self === window.top && location.hash !== currentPath)
      history.replaceState(history.state, "", currentPath);
  }, [page, currentPath]);
  const range = zoom ?? period;
  const [follow, setFollow] = useState(false);
  const following = follow && page === "queries" && !id && !signedOut && !zoom;
  useEffect(() => {
    if (!following) {
      if (follow) setFollow(false);
      return;
    }
    const timer = setInterval(() => {
      const end = demo.followQuery();
      setWindow(({ period: currentPeriod }) => ({ period: preset(currentPeriod.hours ?? 24, end) }));
      refresh(demo.read());
    }, 3000);
    return () => clearInterval(timer);
  }, [demo, follow, following]);
  const {
    tab, found, coverage, selected, inspectorPage, inspectorTitle, kind, createTitle, copyFrom, draftTitle, heading,
  } = resolveRouteView(route, data);
  const tabRoute = (nextTab: string) => ({ ...route, field: undefined, overrides: false, tab: nextTab === "Overview" ? undefined : nextTab });
  const setTab: SelectTab = Object.assign((nextTab: string) => navigate(tabRoute(nextTab), true), {
    link: (nextTab: string) => routeLink(tabRoute(nextTab), true),
  });
  const [reset, resetPanel] = useState(0);
  const [toast, say] = useState("");
  const [ids, setIds] = useState<string[]>([]);
  const panel = useRef<HTMLElement>(null);
  const active = data.alerts.filter((a) => a.state === "open").length;
  const index = ids.indexOf(id || "");
  const showClock = activityPages.includes(page);

  const { guard, dialog } = useDiscardPrompt();
  const [dependency, createDependency] = useState<Dependency>();
  const pendingRoot = page === "ca" && demo.ca.needsDownload;
  function leavesEditor(next: Route) {
    return (
      page !== next.page || (page !== "settings" && (id !== next.id || !!create !== !!next.create || route.from !== next.from))
    );
  }
  function navigate(next: Route, replace = false, freshSearch = false) {
    const commit = () => commitRoute(next, replace, freshSearch);
    if (leavesEditor(next)) guard(commit);
    else commit();
  }
  // Evidence can predate the active window. Include its query in both the link
  // and the in-app view so the next search can find the same record.
  function queryWindow(next: Route) {
    if (page !== "queries" && next.page === "queries" && next.id) {
      const record = data.queries.find((q) => q.id === next.id);
      if (record && !recent([record], range).length) return { period: preset(72, Date.now() + 1) };
    }
    return { period, zoom };
  }
  function commitRoute(next: Route, replace: boolean, freshSearch: boolean) {
    if (pendingRoot && next.page !== "ca" && !confirmLeavingRoot()) return;
    if (freshSearch) startSearch((n) => n + 1);
    if (page !== next.page && (!inManagement || !isManagement(next.page))) setManageMode(undefined);
    const target = queryWindow(next);
    if (target.period !== period) {
      setWindow(target);
      say("Showing the last 72 hours to include this query.");
    }
    setRoute(next);

    // Embedded previews can have an opaque origin. They still support in-memory navigation.
    if (window.self !== window.top) return;
    if (!location.hash) history.replaceState(history.state, "", currentPath);
    const path = pathOf(next, target.period, target.zoom);
    if (path !== location.hash) {
      if (!replace) historyIndex.current++;
      history[replace ? "replaceState" : "pushState"]({ picketIndex: historyIndex.current }, "", path);
    }
  }
  function routeLink(next: Route, replace = false) {
    return link(pathOf(next, period, zoom), () => navigate(next, replace));
  }
  function destination([destPage, destId, destSearch = "", destTab, destField]: Parameters<Go>): Route {
    return { page: destPage, id: destId, tab: destTab, field: destField, ...(destPage === "queries" ? queryScope(destSearch) : { search: destSearch }) };
  }
  function openDestination(next: Route) {
    const byName = next.page === "queries" && !next.id && next.search.startsWith("name:");
    navigate(next, false, finder || byName);
    if (finder) setFinder(false);
    if (mobileNav) setMobileNav(false);
  }
  const go: Go = Object.assign(
    (...args: Parameters<Go>) => openDestination(destination(args)),
    {
      link: (...args: Parameters<Go>) => {
        const next = destination(args);
        const target = queryWindow(next);
        return link(pathOf(next, target.period, target.zoom), () => openDestination(next));
      },
    },
  );
  function changed(label: string) {
    refresh(demo.read());
    say(label);
  }
  function panelOpener() {
    if (coverage) return document.querySelector<HTMLElement>(".suricata-download .note-heading a");
    return document.querySelector<HTMLElement>(create ? ".page-heading .action" : ".workspace tr[aria-selected=true] a");
  }
  function dismiss() {
    const opener = panelOpener();
    guard(() => {
      commitRoute(dismissDestination(coverage, route, ctx.copyFrom?.id), true, false);
      requestAnimationFrame(() => opener?.focus({ preventScroll: true }));
    });
  }
  // Remount the editor for fresh record values, but keep the user's place in the inspector.
  function activeBody() {
    return panel.current?.querySelector<HTMLElement>(".tab-body:not([inert]):not([hidden]), .panel-body:not(:has(.detail-tabs))");
  }
  const position = useRef<{ top: number; section?: string; groups: boolean[] } | null>(null);
  function rowRoute(nextId: string): Route {
    return { ...route, field: undefined, create: false, from: undefined, id: nextId, tab: found ? route.tab : undefined };
  }
  function selectRow(nextId: string, replace = false) {
    if (nextId === id) return;
    const body = activeBody();
    if (body && found) {
      position.current = {
        top: body.scrollTop,
        section: body.dataset.panel,
        groups: Array.from(body.querySelectorAll<HTMLDetailsElement>(".edge-group"), (group) => group.open),
      };
    }
    navigate(rowRoute(nextId), replace);
  }
  useLayoutEffect(() => {
    const saved = position.current;
    position.current = null;
    const body = activeBody();
    if (!saved || !body || body.dataset.panel !== saved.section) return;
    body.querySelectorAll<HTMLDetailsElement>(".edge-group").forEach((group, i) => {
      group.open = saved.groups[i] ?? group.open;
    });
    body.scrollTop = saved.top;
  }, [id]);
  function cycle(step: number) {
    const next = ids[index + step];
    if (index >= 0 && next) selectRow(next, true);
  }
  useEffect(() => {
    function beforeUnload(event: BeforeUnloadEvent) {
      if (!pendingRoot && !hasDraft()) return;
      event.preventDefault();
    }
    function onPop(event: PopStateEvent) {
      // A manually entered hash creates an entry without application state.
      const previousIndex = navigationIndex(event.state);
      const nextIndex = previousIndex ?? historyIndex.current + 1;
      if (nextIndex === historyIndex.current) return;
      if (previousIndex === undefined) history.replaceState({ picketIndex: nextIndex }, "");
      const next = readRoute();
      const blocksRoot = pendingRoot && next.page !== "ca" && !confirmLeavingRoot();
      const blocksDraft =
        (leavesEditor(next) || document.querySelector(".dependency [data-unsaved]")) &&
        hasDraft() &&
        !window.confirm("Discard unsaved changes?");
      if (blocksRoot || blocksDraft) {
        history.go(historyIndex.current - nextIndex);
        return;
      }
      historyIndex.current = nextIndex;
      if (activityPages.includes(next.page) && !next.create) {
        setFollow(false);
        setWindow(readQueryWindow());
      }
      createDependency(undefined);
      setManageMode(undefined);
      setRoute(next);
    }
    window.addEventListener("popstate", onPop);
    window.addEventListener("beforeunload", beforeUnload);
    return () => {
      window.removeEventListener("popstate", onPop);
      window.removeEventListener("beforeunload", beforeUnload);
    };
  });
  useEffect(() => {
    document.title = (signedOut ? "Signed out" : pages[page]) + " · Picket";
    if (panel.current) {
      panel.current.scrollTop = 0;
      if (create) panel.current.querySelector("input")?.focus();
      else panel.current.querySelector<HTMLButtonElement>('[aria-label="Close details"]')?.focus({ preventScroll: true });
    }
  }, [id, page, signedOut, create, coverage]);
  useEffect(() => {
    if (panel.current) {
      panel.current.scrollTop = 0;
      panel.current.querySelector(".tab-body:not([inert])")?.scrollTo(0, 0);
    }
  }, [tab]);
  // Read the latest settings when navigating. Refreshing data is not navigation.
  const revealLinkedSetting = useEffectEvent(() => {
    const field = settingIndex(data).find((s) =>
      s.page === page && fieldPath(s.field) === route.field &&
      (s.targets ? s.targets.some((t) => t.id === id) : s.id === id),
    )?.field;
    const root = activeBody() ?? document.querySelector(".system-settings,.admin-page");
    if (!root || !field || !revealSetting(root, field)) say("This setting is unavailable for the current configuration.");
  });
  useEffect(() => {
    if (!route.field || signedOut || route.overrides) return;
    const frame = requestAnimationFrame(() => revealLinkedSetting());
    return () => cancelAnimationFrame(frame);
  }, [page, id, tab, route.field, route.overrides, signedOut, searchRun]);
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => say(""), 3000);
    return () => clearTimeout(t);
  }, [toast]);
  useEffect(() => {
    if (signedOut) return;
    function key(e: KeyboardEvent) {
      handleAppKeydown(e, {
        panel: panel.current,
        panelOpener,
        openFinder: () => setFinder(true),
        guard,
        selected,
        dismiss,
        found: !!found,
        cycle,
      });
    }
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  });
  if (signedOut) return <SignedOutScreen onSignIn={() => setSignedOut(false)} />;

  const ctx = {
    openTrial(profile: string) {
      setWindow({ period: preset(period.hours ?? 24, Date.now() + 1) });
      go("profiles", profile);
    },
    healthSource,
    createDependency,
    data,
    go,
    range,
    resetZoom: zoom ? () => setZoom() : undefined,
    tab,
    setTab,
    demo,
    changed,
    copyFrom,
    duplicate: (from: string) => routeLink({ page, create: true, search, filters: route.filters, from }),
    overridesOnly: !!route.overrides,
    toggleOverrides: () => navigate({ ...route, field: undefined, overrides: !route.overrides }, true),
  };
  const inspectorKey = inspectorKeyFor(page, id, route.from, reset, data);
  return (
    <div onSubmitCapture={() => say("")} className={consoleClassName(rail, compact, selected)}>
      <TopHeader
        go={go}
        rail={rail}
        setRail={setRail}
        openFinder={() => setFinder(true)}
        choice={choice}
        theme={theme}
        saveTheme={saveTheme}
        data={data}
        compact={compact}
        setCompact={setCompact}
        onResetDemo={() =>
          guard(() => {
            setFollow(false);
            const next = session();
            setDemo(next);
            refresh(next.read());
            resetPanel((v) => v + 1);
            setTab("Overview");
            say("Demo data restored");
          })
        }
        onSignOut={() => guard(() => setSignedOut(true))}
      />
      <ConsoleNavigation
        page={page}
        active={active}
        go={go}
        inManagement={inManagement}
        showManage={showManage}
        manageMode={manageMode}
        setManageMode={setManageMode}
        manageNav={manageNav}
        mobileNav={mobileNav}
        setMobileNav={setMobileNav}
      />
      <main
        className="workspace"
        key={page}
        onFocusCapture={(e) => handleWorkspaceFocusCapture(e, panel.current)}
      >
        <PageHeading
          page={page}
          data={data}
          createTitle={createTitle}
          kind={kind}
          createLink={routeLink({ page, search, filters: route.filters, create: true })}
          following={following}
          id={id}
          search={search}
          filters={route.filters}
          range={range}
          showClock={showClock}
          navigate={navigate}
          setWindow={setWindow}
          setFollow={setFollow}
        />
        <WorkspacePageContent
          page={page}
          id={id}
          search={search}
          filters={route.filters}
          reset={reset}
          searchRun={searchRun}
          ctx={ctx}
          period={period}
          zoom={zoom}
          range={range}
          following={following}
          setFollow={setFollow}
          setZoom={setZoom}
          rowRoute={rowRoute}
          selectRow={selectRow}
          navigate={navigate}
          route={route}
          setIds={setIds}
        />
      </main>
      {selected && (
        <aside className="inspector" tabIndex={-1} ref={panel} aria-label={create ? draftTitle : inspectorTitle}>
          <InspectorContent
            key={inspectorKey}
            page={inspectorPage}
            id={id}
            createTitle={create ? draftTitle : ""}
            heading={heading}
            context={ctx}
            dismiss={dismiss}
          />
        </aside>
      )}
      {dependency && <DependencyPanel request={dependency} context={ctx} close={() => createDependency(undefined)} />}
      {dialog}
      {finder && <Finder data={data} range={range} go={go} close={() => setFinder(false)} />}
      {toast && (
        <output className="toast">
          <Check size={16} />
          {toast}
        </output>
      )}
    </div>
  );
}
createRoot(required(document.getElementById("root"), "root element")).render(<App />);

function DependencyPanel({ request, context, close }: {
  request: Dependency;
  context: Omit<DetailProps, "nameDraft">;
  close: () => void;
}) {
  const [child, createDependency] = useState<Dependency>();
  const panel = useRef<HTMLDivElement>(null);
  const title = "New " + required(newKind(request.page), "resource type");
  function dismiss() {
    if (!panel.current?.querySelector("[data-unsaved]") || window.confirm("Discard unsaved changes?")) close();
  }
  return (
    <Dialog.Root open disablePointerDismissal onOpenChange={(open) => { if (!open) dismiss(); }}>
      <Dialog.Portal container={document.querySelector<HTMLElement>(".console")}>
        <Dialog.Popup className="inspector dependency" ref={panel} aria-label={title} finalFocus={request.trigger}>
          <InspectorContent
            page={request.page}
            createTitle={title}
            context={{ ...context, createDependency, copyFrom: undefined, overridesOnly: false }}
            heading=""
            dismiss={dismiss}
            cancelNew={close}
            dependency={{ ...request, select: (id) => { request.select(id); close(); } }}
          />
        </Dialog.Popup>
      </Dialog.Portal>
      {child && <DependencyPanel request={child} context={context} close={() => createDependency(undefined)} />}
    </Dialog.Root>
  );
}

function initialInspectorName(create: boolean, copyFrom: DetailProps["copyFrom"], heading: string) {
  if (!create) return heading;
  return copyFrom ? copyFrom.name + " copy" : "";
}

function InspectorHeading({
  page,
  id,
  create,
  createTitle,
  heading,
  ctx,
}: {
  page: List | "ids";
  id?: string;
  create: boolean;
  createTitle: string;
  heading: string;
  ctx: DetailProps;
}) {
  if (page === "ids") return <strong>{heading}</strong>;
  if (create) return <strong>{createTitle}</strong>;
  return (
    <RecordTitle page={page} id={required(id, "record ID")} saved={heading} ctx={ctx}>
      {page === "profiles" ? <ProfileLabel data={ctx.data} id={id} /> : heading}
    </RecordTitle>
  );
}

function InspectorBody({
  page,
  id,
  create,
  ctx,
  dependency,
  cancelNew,
  dismiss,
}: {
  page: List | "ids";
  id?: string;
  create: boolean;
  ctx: DetailProps;
  dependency?: Dependency;
  cancelNew?: () => void;
  dismiss: () => void;
}) {
  if (page === "ids") return <CoverageDetails key={id} id={id} ctx={ctx} />;
  if (!create) return <Details page={page} id={required(id, "record ID")} ctx={ctx} />;
  if (page === "unifi") return <NewEdge ctx={ctx} cancel={dismiss} />;
  if (page === "feeds") return <FeedSettings ctx={ctx} cancelNew={dismiss} />;
  if (page === "bundles") return <NewBundle ctx={ctx} cancel={dismiss} />;
  if (isArea(page)) return <CatalogEditor ctx={ctx} page={page} dependency={dependency} cancelNew={cancelNew ?? dismiss} />;
  return <NewProfile ctx={ctx} cancel={dismiss} />;
}

function InspectorContent({
  dependency,
  cancelNew,
  page,
  id,
  heading,
  createTitle,
  context,
  dismiss,
}: {
  cancelNew?: () => void;
  dependency?: Dependency;
  page: List | "ids";
  id?: string;
  heading: string;
  createTitle: string;
  context: Omit<DetailProps, "nameDraft">;
  dismiss: () => void;
}) {
  const create = !!createTitle;
  const ctx: DetailProps = {
    ...context,
    nameDraft: useState(initialInspectorName(create, context.copyFrom, heading)),
  };
  const isTabBody = create || page === "ids" || (page === "upstreams" && ctx.data.upstreams.some((u) => u.id === id && u.owner));
  return (
    <>
      {" "}
      <div className="panel-head">
        <InspectorHeading page={page} id={id} create={create} createTitle={createTitle} heading={heading} ctx={ctx} />
        <button className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className={isTabBody ? "tab-body" : "panel-body"}>
        <InspectorBody page={page} id={id} create={create} ctx={ctx} dependency={dependency} cancelNew={cancelNew} dismiss={dismiss} />
      </div>
    </>
  );
}
