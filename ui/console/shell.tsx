import { useRowLinks } from "./row-links";
import { useEffect, useLayoutEffect, useRef, useState, type FocusEvent, type ReactNode, type RefObject } from "react";
import { Menu } from "@base-ui/react/menu";
import { Dialog } from "@base-ui/react/dialog";
import {
  Check,
  ChevronDown,
  Command,
  Contrast,
  LogOut,
  Moon,
  PanelLeft,
  PanelLeftClose,
  PanelLeftOpen,
  Rows3,
  Search,
  Settings2,
  Sun,
  TriangleExclamationPoint,
  X,
} from "lucide-react";
import { Brand } from "./art";
import { icons } from "./icons";
import { useShellOverlay } from "./overlay-context";
import { fmt, groups, isManagement, moreLinks, pages, phoneLinks, sections, type Go, type Page } from "./routes";

export type Theme = "dark" | "light";

function safeMatchMedia(query: string): MediaQueryList | null {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return null;
  return window.matchMedia(query);
}

export function useBrowserDark(): boolean {
  const [media] = useState(() => safeMatchMedia("(prefers-color-scheme: dark)"));
  const [dark, setDark] = useState(() => media?.matches ?? false);
  useEffect(() => {
    if (!media) return;
    const update = () => setDark(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, [media]);
  return dark;
}

export function useApplyTheme(theme: Theme) {
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);
}

export function SignedOutFrame({ title, children }: Readonly<{ title: string; children: ReactNode }>) {
  return (
    <main className="console signed-out">
      <section>
        <Brand />
        <h1>{title}</h1>
        {children}
      </section>
    </main>
  );
}

type ManageMode = "labels" | "icons" | "hidden" | undefined;

export interface ConsoleShellProps {
  page: Page;
  go: Go;
  activeAlerts: number | null | undefined;
  pendingKeys?: number;
  navCounts?: Partial<Record<Page, number>>;
  version: string;
  userLabel: string;
  theme: Theme;
  themeChoice: Theme | null;
  onThemeChange: (next: Theme | null) => void;
  compact: boolean;
  onCompactChange: (next: boolean) => void;
  selected: boolean;
  onOpenFinder: () => void;
  mobileNav: boolean;
  onMobileNavChange: (open: boolean) => void;
  manageMode: ManageMode;
  onManageModeChange: (mode: ManageMode) => void;
  onLogOut: () => void;
  logOutDisabled?: boolean;
  topExtras?: ReactNode;
  accountMenuExtras?: ReactNode;
  accountTriggerExtra?: ReactNode;
  banners?: ReactNode;
  sessionBanners?: ReactNode;
  inspector?: ReactNode;
  inspectorRef?: RefObject<HTMLElement | null>;
  toast?: string;
  /** The toast says that something didn't work. */
  toastWarning?: boolean;
  onSubmitCapture?: () => void;
  workspaceKey?: string;
  children: ReactNode;
  overlays?: ReactNode;
}

function themeTitle(choice: Theme | null, active: Theme): string {
  if (choice === "light") return "Light theme";
  if (choice === "dark") return "Dark theme";
  return "Auto · " + (active === "dark" ? "Dark" : "Light");
}

function ThemeIcon({ choice }: Readonly<{ choice: Theme | null }>) {
  if (choice === "light") return <Sun />;
  if (choice === "dark") return <Moon />;
  return <Contrast />;
}

export function overlayBlocksShortcut(target: Element): boolean {
  // Base UI keeps closed Select positioners mounted and hidden. Still ignore
  // keys from an overlay that closed while the event bubbled to the window.
  return (
    !!document.querySelector(":is([role=dialog],[role=alertdialog],.floating):not([hidden])") ||
    !!target.closest(".floating,[role=dialog],[role=alertdialog]")
  );
}

/** Whether so much of a control is behind the panel that its focus ring says nothing. */
function isCovered(control: Element, edge: number) {
  const { left, width } = control.getBoundingClientRect();
  return edge - left < Math.min(width / 2, 48);
}

function redirectInspectorFocus(
  event: FocusEvent<HTMLElement>,
  aside: HTMLElement | null | undefined,
) {
  if (!aside || !event.target.matches(":focus-visible")) return;
  const edge = aside.getBoundingClientRect().left;
  if (!isCovered(event.target, edge)) return;
  const backwards =
    event.relatedTarget instanceof Node &&
    (event.target.compareDocumentPosition(event.relatedTarget) & Node.DOCUMENT_POSITION_FOLLOWING);
  if (backwards) {
    // With nothing left of the page in sight, the navigation before it comes next.
    const controls = event.currentTarget.parentElement?.querySelectorAll<HTMLElement>("button:enabled, a[href], [tabindex='0']") ?? [];
    const previous = Array.from(controls).findLast(
      (el) =>
        (el.compareDocumentPosition(event.target) & Node.DOCUMENT_POSITION_FOLLOWING) &&
        el.offsetWidth &&
        !isCovered(el, edge),
    );
    if (previous) {
      previous.focus();
      return;
    }
  }
  aside.querySelector<HTMLButtonElement>('[aria-label="Close details"]')?.focus();
}

function ThemeMenu({
  theme,
  themeChoice,
  onThemeChange,
}: Readonly<{
  theme: Theme;
  themeChoice: Theme | null;
  onThemeChange: (next: Theme | null) => void;
}>) {
  const active = useShellOverlay();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!active) setOpen(false);
  }, [active]);
  return (
    <Menu.Root modal={false} open={active && open} onOpenChange={(next) => setOpen(active && next)}>
      <Menu.Trigger className="icon" aria-label="Switch theme" title={themeTitle(themeChoice, theme)}>
        <ThemeIcon choice={themeChoice} />
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Positioner className="floating" align="end" sideOffset={8} collisionPadding={8}>
          <Menu.Popup className="popup theme-menu" aria-label="Theme">
            <Menu.RadioGroup
              value={themeChoice ?? "auto"}
              onValueChange={(next: Theme | "auto") => onThemeChange(next === "auto" ? null : next)}
            >
              {(
                [
                  ["light", Sun, "Light"],
                  ["dark", Moon, "Dark"],
                  ["auto", Contrast, "Auto"],
                ] as const
              ).map(([value, Icon, label]) => (
                <Menu.RadioItem key={value} value={value} className="option" closeOnClick>
                  <Icon size={16} />
                  {label}
                  <Menu.RadioItemIndicator>
                    <Check size={15} />
                  </Menu.RadioItemIndicator>
                </Menu.RadioItem>
              ))}
            </Menu.RadioGroup>
          </Menu.Popup>
        </Menu.Positioner>
      </Menu.Portal>
    </Menu.Root>
  );
}

/** A page opened from the menu gets the focus. Focus still in the menu goes back to its button. */
function afterAccountMenu() {
  const chosen = document.activeElement;
  // The click that closed the menu may have put the focus in a field, where it stays.
  if (chosen && chosen !== document.body && !chosen.closest(".account-menu")) return false;
  if (!(chosen instanceof HTMLAnchorElement)) return true;
  // Leaving a draft asks first, in a dialog of its own.
  if (!document.querySelector("[role=alertdialog]")) document.querySelector<HTMLElement>(".workspace")?.focus();
  return false;
}

function AccountMenu({
  userLabel,
  version,
  compact,
  onCompactChange,
  go,
  accountMenuExtras,
  logOutDisabled,
  onLogOut,
}: Readonly<{
  userLabel: string;
  version: string;
  compact: boolean;
  onCompactChange: (next: boolean) => void;
  go: Go;
  accountMenuExtras?: ReactNode;
  logOutDisabled?: boolean;
  onLogOut: () => void;
}>) {
  const initial = (userLabel.trim()[0] ?? "A").toUpperCase();
  const active = useShellOverlay();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!active) setOpen(false);
  }, [active]);
  return (
    <Menu.Root modal={false} open={active && open} onOpenChange={(next) => setOpen(active && next)}>
      <Menu.Trigger className="avatar" aria-label="Account menu" title={userLabel}>
        {initial}
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Positioner className="floating" align="end" sideOffset={8} collisionPadding={8}>
          <Menu.Popup className="popup account-menu" finalFocus={afterAccountMenu}>
            <Menu.Group>
              <Menu.GroupLabel className="account-label">
                <strong>{userLabel}</strong>
                <small>{version ? `Picket v${version}` : "Picket"}</small>
              </Menu.GroupLabel>
              <Menu.CheckboxItem className="option" checked={compact} onCheckedChange={onCompactChange}>
                <Rows3 size={16} />
                Compact rows
                <span className="switch" data-checked={compact || undefined} aria-hidden="true">
                  <span />
                </span>
              </Menu.CheckboxItem>
              <Menu.LinkItem className="option" closeOnClick {...go.link("admin")}>
                <icons.admin size={16} /> Administration
              </Menu.LinkItem>
              {accountMenuExtras}
              <Menu.Item className="option" disabled={logOutDisabled} onClick={onLogOut}>
                <LogOut size={16} />
                Log out
              </Menu.Item>
            </Menu.Group>
          </Menu.Popup>
        </Menu.Positioner>
      </Menu.Portal>
    </Menu.Root>
  );
}

function PhoneSections({ entries, page, go }: Readonly<{ entries: [string, Page[]][]; page: Page; go: Go }>) {
  return (
    <>
      {entries.map(([group, items]) => (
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
      ))}
    </>
  );
}

function alertsNavSummary(activeAlerts: number | null | undefined): {
  badge: string | null;
  label: string;
  unavailable?: boolean;
} {
  if (typeof activeAlerts === "number") {
    return { badge: activeAlerts > 0 ? fmt(activeAlerts) : null, label: `Alerts, ${fmt(activeAlerts)} open` };
  }
  if (activeAlerts === null) {
    return { badge: "?", label: "Alerts, open count unavailable", unavailable: true };
  }
  return { badge: null, label: "Alerts" };
}

function navItemSummary(
  p: Page,
  activeAlerts: number | null | undefined,
  pendingKeys: number,
  navCounts: Partial<Record<Page, number>>,
): { badge: string | null; label: string; unavailable?: boolean } {
  if (p === "alerts") return alertsNavSummary(activeAlerts);
  if (p === "unifi") {
    const count = pendingKeys > 0 ? pendingKeys : (navCounts.unifi ?? 0);
    if (count === 0) return { badge: null, label: pages[p] };
    const unit = count === 1 ? "key" : "keys";
    return { badge: fmt(count), label: `${pages[p]}, ${count} pending ${unit}` };
  }
  const count = navCounts[p] ?? 0;
  const label = count > 0 ? `${pages[p]}, ${count} needing attention` : pages[p];
  return { badge: count > 0 ? fmt(count) : null, label };
}

function NavGroups({
  entries,
  page,
  activeAlerts,
  pendingKeys = 0,
  navCounts = {},
  go,
}: Readonly<{
  entries: [string, Page[]][];
  page: Page;
  activeAlerts: number | null | undefined;
  pendingKeys?: number;
  navCounts?: Partial<Record<Page, number>>;
  go: Go;
}>) {
  return (
    <>
      {entries.map(([name, items]) => (
        <div key={name} className="nav-group">
          <h3>{name}</h3>
          {items.map((p) => {
            const Icon = icons[p];
            const { badge, label, unavailable } = navItemSummary(p, activeAlerts, pendingKeys, navCounts);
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
                {badge && <b aria-hidden={unavailable || undefined}>{badge}</b>}
              </a>
            );
          })}
        </div>
      ))}
    </>
  );
}

function useShellRail() {
  const [desktopRail, setDesktopRail] = useState(true);
  const [tabletRail, setTabletRail] = useState(true);
  const [narrow, setNarrow] = useState(() => safeMatchMedia("(max-width: 1160px)")?.matches ?? false);
  useEffect(() => {
    const media = safeMatchMedia("(max-width: 1160px)");
    if (!media) return;
    const resize = () => setNarrow(media.matches);
    media.addEventListener("change", resize);
    return () => media.removeEventListener("change", resize);
  }, []);
  return narrow ? ([tabletRail, setTabletRail] as const) : ([desktopRail, setDesktopRail] as const);
}

function MobileNavDialog({
  open,
  onOpenChange,
  page,
  go,
}: Readonly<{
  open: boolean;
  onOpenChange: (open: boolean) => void;
  page: Page;
  go: Go;
}>) {
  const active = useShellOverlay();
  return (
    <Dialog.Root open={active && open} onOpenChange={(next) => onOpenChange(active && next)}>
      <Dialog.Trigger className={"nav-more" + (!phoneLinks.includes(page) ? " current" : "")}>
        More <ChevronDown size={14} />
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Popup className="mobile-nav" finalFocus={active ? undefined : false}>
          <div className="mobile-nav-heading">
            <Dialog.Title>Navigation</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close navigation">
              <X size={19} />
            </Dialog.Close>
          </div>
          <nav className="manage-menu" aria-label="More pages">
            <PhoneSections entries={[["Workspace", moreLinks], ...sections]} page={page} go={go} />
          </nav>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function ManageSidebar({
  manageNav,
  manageMode,
  onManageModeChange,
  page,
  activeAlerts,
  navCounts,
  go,
}: Readonly<{
  manageNav: RefObject<HTMLElement | null>;
  manageMode: ManageMode;
  onManageModeChange: (mode: ManageMode) => void;
  page: Page;
  activeAlerts: number | null | undefined;
  navCounts?: Partial<Record<Page, number>>;
  go: Go;
}>) {
  return (
    <nav ref={manageNav} id="management" aria-label="Manage" className={"manage-nav " + (manageMode ?? "labels")}>
      <div className="manage-heading">
        <strong>Manage</strong>
        <button
          className="icon shrink-nav"
          aria-label="Collapse Manage"
          title="Collapse Manage"
          onClick={() => onManageModeChange("icons")}
        >
          <PanelLeftClose size={16} />
        </button>
        <button
          className="icon expand-nav"
          aria-label="Expand Manage"
          title="Expand Manage"
          onClick={() => onManageModeChange("labels")}
        >
          <PanelLeftOpen size={16} />
        </button>
      </div>
      <div className="manage-groups">
        <NavGroups entries={sections} page={page} activeAlerts={activeAlerts} navCounts={navCounts} go={go} />
      </div>
    </nav>
  );
}

export function ConsoleShell({
  page,
  go,
  activeAlerts,
  pendingKeys = 0,
  navCounts = {},
  version,
  userLabel,
  theme,
  themeChoice,
  onThemeChange,
  compact,
  onCompactChange,
  selected,
  onOpenFinder,
  mobileNav,
  onMobileNavChange,
  manageMode,
  onManageModeChange,
  onLogOut,
  logOutDisabled,
  topExtras,
  accountMenuExtras,
  accountTriggerExtra,
  banners,
  sessionBanners,
  inspector,
  inspectorRef,
  toast,
  toastWarning = false,
  onSubmitCapture,
  workspaceKey,
  children,
  overlays,
}: Readonly<ConsoleShellProps>) {
  const inManagement = isManagement(page);
  const showManage = manageMode ? manageMode !== "hidden" : inManagement;
  const [rail, setRail] = useShellRail();
  const manageNav = useRef<HTMLElement>(null);
  const workspace = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    if (showManage) manageNav.current?.querySelector('[aria-current="page"]')?.scrollIntoView({ block: "nearest" });
  }, [page, showManage, manageMode]);

  const rowLinks = useRowLinks();
  const shellClass = ["console", rail ? "rail" : "", compact ? "compact" : "", selected ? "inspecting" : ""].join(" ");

  function skipNavigation() {
    const main = workspace.current;
    if (!main) return;
    const panel = inspectorRef?.current;
    const target = panel && getComputedStyle(main).visibility === "hidden" ? panel : main;
    target.focus();
  }

  return (
    <div onSubmitCapture={onSubmitCapture} className={shellClass} {...rowLinks}>
      <button type="button" className="skip-navigation" onClick={skipNavigation}>
        Skip to content
      </button>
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
        <button className="global" onClick={onOpenFinder} aria-label="Search Picket">
          <Search />
          <span>Search Picket</span>
          <kbd>{navigator.userAgent.includes("Macintosh") ? <Command /> : "Ctrl"} K</kbd>
        </button>
        <div className="top-actions">
          {topExtras}
          <ThemeMenu theme={theme} themeChoice={themeChoice} onThemeChange={onThemeChange} />
          {accountTriggerExtra}
          <AccountMenu
            userLabel={userLabel}
            version={version}
            compact={compact}
            onCompactChange={onCompactChange}
            go={go}
            accountMenuExtras={accountMenuExtras}
            logOutDisabled={logOutDisabled}
            onLogOut={onLogOut}
          />
        </div>
      </header>
      <nav className="sidebar" aria-label="Main navigation">
        <NavGroups
          entries={groups}
          page={page}
          activeAlerts={activeAlerts}
          pendingKeys={pendingKeys}
          navCounts={navCounts}
          go={go}
        />
        <button
          className="navlink manage-link overflow-link"
          title="Manage"
          aria-label="Manage"
          aria-expanded={showManage}
          aria-controls={showManage ? "management" : undefined}
          aria-current={inManagement ? "location" : undefined}
          onClick={() => onManageModeChange(showManage ? "hidden" : "labels")}
        >
          <Settings2 />
          <span>Manage</span>
        </button>
        <MobileNavDialog open={mobileNav} onOpenChange={onMobileNavChange} page={page} go={go} />
      </nav>
      {showManage && (
        <ManageSidebar
          manageNav={manageNav}
          manageMode={manageMode}
          onManageModeChange={onManageModeChange}
          page={page}
          activeAlerts={activeAlerts}
          navCounts={navCounts}
          go={go}
        />
      )}
      <main
        className="workspace"
        ref={workspace}
        tabIndex={-1}
        key={workspaceKey ?? page}
        onFocusCapture={(e) => redirectInspectorFocus(e, inspectorRef?.current)}
      >
        {banners}
        {children}
      </main>
      {inspector}
      {sessionBanners}
      {overlays}
      {toast && (
        <output className="toast">
          {toastWarning ? <TriangleExclamationPoint size={16} className="amber" /> : <Check size={16} />}
          <span>{toast}</span>
        </output>
      )}
    </div>
  );
}
