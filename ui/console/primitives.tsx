import {
  Children,
  cloneElement,
  createContext,
  Fragment,
  isValidElement,
  useCallback,
  useContext,
  useEffect,
  useEffectEvent,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ChangeEvent,
  type ComponentProps,
  type CompositionEvent,
  type ReactElement,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { Combobox } from "@base-ui/react/combobox";
import { Select } from "@base-ui/react/select";
import { Popover } from "@base-ui/react/popover";
import { Tabs } from "@base-ui/react/tabs";
import { Switch } from "@base-ui/react/switch";
import { Dialog } from "@base-ui/react/dialog";
import {
  type LucideIcon,
  ArrowUpRight,
  Check,
  CircleQuestionMark,
  RotateCcw,
  X,
  ChevronDown,
  ChevronRight,
  Info,
  TriangleExclamationPoint,
  Bell,
  Binoculars,
  ChartColumn,
  Gauge,
  File,
  Files,
  List,
  ChartGantt,
  FileSearch,
  Search,
  RotateCcwClock,
  ShieldAlert,
  Settings,
  Network,
  Rss,
} from "lucide-react";
import { ActionHint } from "./hint";
import { FieldError, revealSetting } from "./setting-focus";
import { hasDraft, useScopedDiscardDialog } from "./drafts";
import { SaveDock, UnreachableShown, useShellOverlay } from "./overlay-context";
import { alertTone, fmt, navigationIndex, newKind, type Go, type LinkProps, type LiveFilters, type Page, type SelectTab } from "./routes";

export { ActionHint, alertTone };

export const ClearErrorContext = createContext<(() => void) | undefined>(undefined);

/** Whether the draft around a control is being saved. A disabled fieldset doesn't reach what is no native control. */
const SavingContext = createContext(false);

export function editMark(edited?: boolean) {
  return edited ? { "data-edited": true, "aria-description": "Unsaved change" } : {};
}

const OPTIONAL = "(optional)";

/** The accessible name of a control whose caption has the mark of an optional field. */
export const optionalName = (label: string, optional = true) => (optional ? `${label} ${OPTIONAL}` : label);

// Keep the full name for assistive technology, setting search and deep links.
// Only fixed numeric units move beside the value. Qualifiers like (UTC) stay put.
export function settingCaption(name: string) {
  const label = name.endsWith(` ${OPTIONAL}`) ? name.slice(0, -OPTIONAL.length - 1) : name;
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

export function SettingHelp({ label, help }: Readonly<{ label: string; help: string }>) {
  const active = useShellOverlay();
  const [helpOpen, setHelpOpen] = useState(false);
  useEffect(() => {
    if (!active) setHelpOpen(false);
  }, [active]);
  return (
    <Popover.Root modal={false} open={active && helpOpen} onOpenChange={(next) => setHelpOpen(active && next)}>
      <Popover.Trigger type="button" className="setting-help" aria-label={"Help for " + label} openOnHover closeDelay={100}>
        <CircleQuestionMark size={14} aria-hidden />
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Positioner className="floating" side="top" sideOffset={5} collisionPadding={10}>
          <Popover.Popup className="popup setting-explanation">
            <Popover.Title>{settingCaption(label).text}</Popover.Title>
            <Popover.Description>{help}</Popover.Description>
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}

export function SettingLabel({
  label,
  help,
  htmlFor,
  optional,
}: Readonly<{
  label: string;
  help?: string;
  htmlFor?: string;
  /** Marks a box that may stay empty. Not for a choice or setting that shows its default. */
  optional?: boolean;
}>) {
  const { text } = settingCaption(label);
  const marked = optional ? (
    <>
      {text} <span className="optional-mark">{OPTIONAL}</span>
    </>
  ) : (
    text
  );
  const caption = htmlFor ? <label htmlFor={htmlFor}>{marked}</label> : marked;
  // One element, so that a grid or flex container doesn't part the mark from the name.
  if (!help) return optional && !htmlFor ? <span>{marked}</span> : caption;
  return (
    <span className="setting-label">
      {caption}
      <SettingHelp label={label} help={help} />
    </span>
  );
}

function formatResetTitle(source: string, baseline: string | undefined, unit: string | undefined): string {
  if (!baseline) return "Reset to " + source;
  const suffix = unit && baseline !== "No cap" ? " " + unit : "";
  return "Reset to " + source + " · " + baseline + suffix;
}

function isToggle(child: ReactNode): child is ReactElement<ComponentProps<typeof Toggle>> {
  return isValidElement(child) && child.type === Toggle;
}

export function InheritedField({
  label,
  headingIcon: Icon,
  resetLabel,
  help,
  description,
  source = "Picket default",
  optional,
  baseline,
  reset,
  children,
  inline = false,
}: Readonly<{
  label: string;
  headingIcon?: LucideIcon;
  resetLabel?: string;
  source?: string;
  /** Marks a box that may stay empty and has no default to show. */
  optional?: boolean;
  description?: string;
  help?: string;
  baseline?: string;
  reset?: () => void;
  children: ReactNode;
  inline?: boolean;
}>) {
  const status = reset ? "Overridden" : source;
  // The field already supplies the caption. Link it to the switch instead of
  // rendering a second label. A switch always sits beside its caption.
  const id = useId();
  const items = Children.toArray(children);
  const toggle = items.some(isToggle);
  const caption = <SettingLabel label={label} help={help} htmlFor={toggle ? id : undefined} optional={optional} />;
  const { unit } = settingCaption(label);
  const resetTitle = formatResetTitle(source, baseline, unit);
  return (
    <fieldset className={"inherited-field" + (inline || toggle ? " edge-field" : "")} aria-label={label + " · " + status}>
      <div className={Icon ? "field-source section-title" : "field-source"}>
        {Icon ? (
          <h3>
            <Icon size={16} aria-hidden />
            {caption}
          </h3>
        ) : (
          caption
        )}
        {description && <small className="field-description">{description}</small>}
        <span className="field-status">
          <small className={reset ? "blue" : "muted"} title={status}>
            {status}
          </small>
          {reset && (
            <button
              type="button"
              className="icon reset-field"
              title={resetTitle}
              aria-label={resetLabel ?? "Reset " + label + " to default"}
              onClick={reset}
            >
              <RotateCcw size={14} />
            </button>
          )}
        </span>
      </div>
      {items.map((item) => (isToggle(item) ? cloneElement(item, { inline: true, controlId: id }) : item))}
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
  edgesRequired?: boolean;
  encrypted?: boolean;
  lookup?: boolean;
  independent?: boolean;
};

export type ChoiceOption = { value: string; label: ReactNode };

function selectionLabel(options: readonly ChoiceOption[], value: readonly string[]) {
  if (!value.length) return "None";
  const visible = value.slice(0, 2);
  return (
    <>
      {visible.map((id) => {
        const label = options.find((opt) => opt.value === id)?.label ?? id;
        return typeof label === "string"
          ? <span className="choice-tag" key={id} title={label}>{label}</span>
          : <Fragment key={id}>{label}</Fragment>;
      })}
      {value.length > visible.length && <small>+{value.length - visible.length}</small>}
    </>
  );
}

/** The part of a trigger to open a list at. One that holds many tags is taller than its pane, so take a line in sight. */
function anchorRect(trigger: Element, y?: number): DOMRect {
  const box = trigger.getBoundingClientRect();
  if (box.height <= 120) return box;
  const pane = trigger.closest(".tab-body")?.getBoundingClientRect();
  const top = Math.max(box.top, pane?.top ?? 0);
  const bottom = Math.min(box.bottom, pane?.bottom ?? window.innerHeight);
  const line = y !== undefined && y >= top && y <= bottom ? y - 16 : top;
  return new DOMRect(box.left, Math.max(top, Math.min(line, bottom - 33)), box.width, 33);
}

/**
 * Keeps an open list of several choices where it opened and as high as it was. Each choice changes the
 * field and what is above it, and each letter typed the length of the list, under the next tap.
 */
export function useSteadyList() {
  const trigger = useRef<HTMLButtonElement>(null);
  const held = useRef<{ rect: DOMRect; width: number; height: number } | null>(null);
  const [anchor] = useState(() => ({
    getBoundingClientRect() {
      const last = held.current;
      if (last?.width === window.innerWidth && last.height === window.innerHeight) return last.rect;
      const rect = trigger.current ? anchorRect(trigger.current) : new DOMRect();
      held.current = { rect, width: window.innerWidth, height: window.innerHeight };
      return rect;
    },
  }));
  const popup = useCallback((el: HTMLDivElement | null) => {
    if (!el) return;
    const frame = requestAnimationFrame(() => {
      el.style.minHeight = `min(${el.offsetHeight}px, var(--available-height))`;
    });
    return () => cancelAnimationFrame(frame);
  }, []);
  function onOpenChange(open: boolean, event?: Event) {
    if (!open || !trigger.current) return;
    const y = event instanceof MouseEvent && event.detail > 0 ? event.clientY : undefined;
    held.current = { rect: anchorRect(trigger.current, y), width: window.innerWidth, height: window.innerHeight };
  }
  return { trigger, anchor, popup, onOpenChange };
}

type ListOption = ChoiceOption & { search?: string; detail?: ReactNode };

interface SearchListProps {
  label: string;
  noun?: string;
  options: readonly ListOption[];
  disabled?: boolean;
  edited?: boolean;
  /** Why an option can't be chosen. */
  unavailable?: (id: string) => string | undefined;
  /** A value that is not in the list but valid, read from what was typed in the search. */
  other?: (text: string) => string | undefined;
}

/** What a list with a search shows: its options, and a typed value that it does not have. */
function useSearchList({ options, disabled, other }: SearchListProps, chosen: readonly string[]) {
  const saving = useContext(SavingContext);
  const [typed, setTyped] = useState("");
  const byId = new Map<string, ListOption>(options.map((option) => [option.value, option]));
  if (other) for (const id of chosen) if (id && !byId.has(id)) byId.set(id, { value: id, label: id });
  const added = other?.(typed.trim());
  const add = added !== undefined && !byId.has(added) ? added : undefined;
  return {
    byId,
    add,
    root: {
      modal: false,
      autoHighlight: true,
      disabled: disabled || saving,
      items: add === undefined ? [...byId.keys()] : [...byId.keys(), add],
      inputValue: typed,
      onInputValueChange: setTyped,
      filter: (id: string, query: string) => {
        if (id === add) return true;
        const option = byId.get(id);
        const text = option?.search ?? (typeof option?.label === "string" ? `${option.label} ${id}` : id);
        return text.toLowerCase().includes(query.trim().toLowerCase());
      },
    },
  };
}

function SearchListPopup({
  label, noun = "options", unavailable, other, list: { byId, add }, several = false, steady, children,
}: Readonly<SearchListProps & {
  list: ReturnType<typeof useSearchList>; several?: boolean; steady: ReturnType<typeof useSteadyList>; children?: ReactNode;
}>) {
  return (
    <Combobox.Portal>
      <Combobox.Positioner className="floating" anchor={steady.anchor} sideOffset={6} align="start" collisionPadding={8}>
        <Combobox.Popup ref={steady.popup} className="popup choices multi-options">
          <label className="source-search">
            <Search />
            <Combobox.Input
              type="search"
              aria-label={`Search ${noun}`}
              placeholder={other ? "Search or type a new one…" : `Search ${noun}…`}
            />
          </label>
          <Combobox.Empty>No matching {noun}</Combobox.Empty>
          <Combobox.List aria-label={label}>
            {(id: string) => {
              const reason = unavailable?.(id);
              return (
                <Combobox.Item className="option" key={id} value={id} disabled={Boolean(reason)}>
                  {several && <MultiCheck />}
                  {id === add ? <span className="blue">+ Add “{id}”</span> : byId.get(id)?.label}
                  {reason ? <small>{reason}</small> : byId.get(id)?.detail}
                  {!several && !reason && <Check className="single-check" aria-hidden size={14} />}
                </Combobox.Item>
              );
            }}
          </Combobox.List>
          {children}
        </Combobox.Popup>
      </Combobox.Positioner>
    </Combobox.Portal>
  );
}

/** Chooses several of a list. The closed control names what is chosen. */
export function MultiChoice({
  value, onChange, ...props
}: Readonly<SearchListProps & { value: readonly string[]; onChange: (ids: string[]) => void }>) {
  const active = useShellOverlay();
  const clearError = useContext(ClearErrorContext);
  const actions = useRef<Combobox.Root.Actions>(null);
  const list = useSearchList(props, value);
  const steady = useSteadyList();
  if (!active) return null;
  return (
    <Combobox.Root<string, true>
      {...list.root}
      multiple
      actionsRef={actions}
      onOpenChange={(open, details) => steady.onOpenChange(open, details.event)}
      value={value}
      onValueChange={(ids) => {
        clearError?.();
        onChange(ids);
      }}
    >
      <Combobox.Trigger ref={steady.trigger} {...editMark(props.edited)} className="choice" aria-label={props.label}>
        <span className="choice-value">{selectionLabel([...list.byId.values()], value)}</span>
        <ChevronDown size={14} />
      </Combobox.Trigger>
      <SearchListPopup {...props} list={list} steady={steady} several>
        <div className="list-foot">
          <small>{fmt(value.length)} selected</small>
          <button type="button" className="text-link" onClick={() => actions.current?.close()}>Done</button>
        </div>
      </SearchListPopup>
    </Combobox.Root>
  );
}

/** Chooses one of a list that can be searched, or, with `other`, a new value. */
export function SearchChoice({
  value, onChange, inherited, ...props
}: Readonly<SearchListProps & { value: string; onChange: (id: string) => void; inherited?: string }>) {
  const active = useShellOverlay();
  const clearError = useContext(ClearErrorContext);
  const list = useSearchList(props, [value]);
  const steady = useSteadyList();
  if (!active) return null;
  return (
    <Combobox.Root<string>
      {...list.root}
      onOpenChange={(open, details) => steady.onOpenChange(open, details.event)}
      value={value || null}
      onValueChange={(id) => {
        if (id === null) return;
        clearError?.();
        onChange(id);
      }}
    >
      <Combobox.Trigger ref={steady.trigger} {...editMark(props.edited)} className="choice" aria-label={props.label}>
        <span className="choice-value">{value ? (list.byId.get(value)?.label ?? value) : inherited}</span>
        <ChevronDown size={14} />
      </Combobox.Trigger>
      <SearchListPopup {...props} list={list} steady={steady} />
    </Combobox.Root>
  );
}

export function Choice({
  value,
  options,
  label,
  onChange,
  small = false,
  icon: Icon,
  create,
  unavailable,
  inherited,
  edited,
  disabled = false,
}: Readonly<{
  value: string;
  options: readonly ChoiceOption[];
  label: string;
  onChange: (id: string) => void;
  create?: Omit<Dependency, "select" | "trigger"> & { open: (request: Dependency) => void };
  small?: boolean;
  icon?: LucideIcon;
  unavailable?: (id: string) => string | undefined;
  inherited?: ReactNode;
  edited?: boolean;
  disabled?: boolean;
}>) {
  const trigger = useRef<HTMLButtonElement>(null);
  const clearError = useContext(ClearErrorContext);
  const shellActive = useShellOverlay();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!shellActive) setOpen(false);
  }, [shellActive]);
  const [showUnavailable, setShowUnavailable] = useState(false);
  const expanding = useRef(false);
  const selected = options.find((opt) => opt.value === value)?.label;
  // What can't be chosen comes last. More than a handful stay folded, unless one of them is the current value.
  const blocked = options.filter((opt) => unavailable?.(opt.value));
  const folded = blocked.length > 5 && !showUnavailable && !blocked.some((opt) => opt.value === value);
  const items: ChoiceOption[] = [
    ...options.filter((opt) => !blocked.includes(opt)),
    ...(create ? [{ value: "$create", label: <span className="blue">+ Create {newKind(create.page)}</span> }] : []),
    ...(folded
      ? [{ value: "$unavailable", label: <span className="muted">Show {fmt(blocked.length)} unavailable</span> }]
      : blocked),
  ];
  const root = {
    items,
    modal: false,
    disabled,
    open: shellActive && open,
    onOpenChange: (next: boolean) => {
      // Showing the rest of the list is no choice, so the list stays open.
      if (!next && expanding.current) {
        expanding.current = false;
        return;
      }
      if (next) setShowUnavailable(false);
      setOpen(shellActive && next);
    },
  };
  const inheritedLabel = value === "" ? inherited : undefined;
  const controls = (
    <>
      <Select.Trigger ref={trigger} {...editMark(edited)} className={"choice" + (small ? " small" : "")} aria-label={label}>
        {Icon && <Icon size={15} aria-hidden />}
        <Select.Value className="choice-value" title={typeof selected === "string" ? selected : undefined} placeholder={inherited}>
          {inheritedLabel}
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
                const reason = opt.value.startsWith("$") ? undefined : unavailable?.(opt.value);
                return (
                  <Select.Item className="option" key={opt.value} value={opt.value} disabled={!!reason}>
                    <Select.ItemText>{opt.label}</Select.ItemText>
                    {reason && <small>{reason}</small>}
                    {!reason && <Check className="single-check" aria-hidden size={14} />}
                  </Select.Item>
                );
              })}
            </Select.List>
          </Select.Popup>
        </Select.Positioner>
      </Select.Portal>
    </>
  );
  return (
    <Select.Root
      {...root}
      value={inherited !== undefined && selected === undefined ? null : value}
      onValueChange={(v) => {
        if (v === "$unavailable") {
          expanding.current = true;
          setShowUnavailable(true);
          return;
        }
        clearError?.();
        if (create && v === "$create") {
          const { open, ...request } = create;
          open({ ...request, select: onChange, trigger });
        } else if (v !== null) onChange(v);
      }}
    >
      {controls}
    </Select.Root>
  );
}

export function Pop({
  trigger,
  label,
  triggerLabel,
  triggerRef,
  children,
  active = false,
  buttonClass = "icon",
}: Readonly<{
  trigger: ReactNode;
  label: string;
  triggerLabel?: string;
  triggerRef?: React.RefObject<HTMLButtonElement | null>;
  children: ReactNode;
  active?: boolean;
  buttonClass?: string;
}>) {
  const shellActive = useShellOverlay();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!shellActive) setOpen(false);
  }, [shellActive]);
  return (
    <Popover.Root modal={false} open={shellActive && open} onOpenChange={(next) => setOpen(shellActive && next)}>
      <Popover.Trigger ref={triggerRef} className={buttonClass + (active ? " selected" : "")} aria-label={triggerLabel ?? label} title={label}>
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
  controlId,
  value,
  onChange,
  label,
  help,
  inline,
  edited,
}: Readonly<{
  controlId?: string;
  value: boolean;
  onChange: (v: boolean) => void;
  label: string;
  help?: string;
  inline?: boolean;
  edited?: boolean;
}>) {
  const id = useId();
  const clearError = useContext(ClearErrorContext);
  const saving = useContext(SavingContext);
  const control = (
    <Switch.Root
      id={controlId ?? (help ? id : undefined)}
      disabled={saving}
      aria-label={label}
      className="switch"
      {...editMark(edited)}
      checked={value}
      onCheckedChange={(next) => {
        clearError?.();
        onChange(next);
      }}
    >
      <Switch.Thumb />
    </Switch.Root>
  );
  if (inline) return control;
  if (help)
    return (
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
  Safety: ShieldAlert,
  Activity: ChartColumn,
  Performance: Gauge,
  Records: List,
  Feeds: Rss,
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
}: Readonly<{
  items: readonly PanelItem[];
  tab: string;
  setTab: SelectTab;
}>) {
  return (
    <Tabs.Root
      className="detail-tabs"
      value={items.some((item) => item.label === tab) ? tab : (items[0]?.label ?? "")}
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
        <Tabs.Panel data-panel={n} keepMounted={n === "Settings" || n === "Records" || n === "Feeds"} className="tab-body" value={n} key={n}>
          {content}
        </Tabs.Panel>
      ))}
    </Tabs.Root>
  );
}

export function State({ tone = "gray", attention, children }: Readonly<{ tone?: string; attention?: boolean; children: ReactNode }>) {
  return (
    <span className={"state " + tone}>
      {attention && <AlertIcon severity={tone === "red" ? "critical" : "warning"} size={16} />}
      {children}
    </span>
  );
}

/** The one mark of something disabled, after its name. Something enabled has none. */
export function DisabledMark({ children = "Disabled" }: Readonly<{ children?: string }>) {
  return <>{" "}<State>{children}</State></>;
}

export type ListSearchChangeEvent = {
  target: HTMLInputElement;
  currentTarget: HTMLInputElement;
};

type ListSearchProps = Omit<
  ComponentProps<"input">,
  "onChange" | "value" | "onCompositionStart" | "onCompositionEnd"
> & {
  label: string;
  value: string;
  icon?: boolean;
  onChange?: (e: ListSearchChangeEvent) => void;
};

type CompositionSession = {
  input: HTMLInputElement;
  index: number | undefined;
  href: string;
  explicit: boolean;
};

function captureComposition(input: HTMLInputElement, explicit: boolean): CompositionSession {
  return {
    input,
    index: navigationIndex(window.history.state),
    href: window.location.href,
    explicit,
  };
}

function sameHistoryEntry(session: CompositionSession): boolean {
  const index = navigationIndex(window.history.state);
  if (session.index !== undefined) return index === session.index;
  return index === undefined && window.location.href === session.href;
}

function isNativeComposing(event: ChangeEvent<HTMLInputElement>): boolean {
  // eslint-disable-next-line no-restricted-syntax -- An input event has no key code, so `isComposingKey` can't judge it.
  return "isComposing" in event.nativeEvent && Boolean(event.nativeEvent.isComposing);
}

export function ListSearch({
  label,
  className,
  value,
  icon = true,
  onChange,
  ...props
}: Readonly<ListSearchProps>) {
  const [draft, setDraft] = useState<string | null>(null);
  const [inputKey, setInputKey] = useState(0);
  const composition = useRef<CompositionSession | null>(null);
  const abandoned = useRef(new WeakSet<HTMLInputElement>());
  const committed = useRef<string | null>(null);
  const prevValue = useRef(value);

  const abandonComposition = useCallback(() => {
    const active = composition.current;
    if (!active) return;
    // Detach the old input so a trailing native IME event cannot edit the restored view.
    abandoned.current.add(active.input);
    composition.current = null;
    committed.current = null;
    setDraft(null);
    setInputKey((key) => key + 1);
  }, []);

  useLayoutEffect(() => {
    if (prevValue.current === value) return;
    prevValue.current = value;
    if (committed.current !== value) committed.current = null;
    abandonComposition();
  }, [value, abandonComposition]);

  useEffect(() => {
    window.addEventListener("popstate", abandonComposition);
    return () => window.removeEventListener("popstate", abandonComposition);
  }, [abandonComposition]);

  function handleCompositionStart(e: CompositionEvent<HTMLInputElement>) {
    if (abandoned.current.has(e.currentTarget)) return;
    composition.current = captureComposition(e.currentTarget, true);
    committed.current = null;
  }

  function handleChange(e: ChangeEvent<HTMLInputElement>) {
    if (abandoned.current.has(e.currentTarget)) return;
    const nativeComposing = isNativeComposing(e);
    if (composition.current && (composition.current.explicit || nativeComposing)) {
      if (!sameHistoryEntry(composition.current)) {
        abandonComposition();
        return;
      }
      setDraft(e.target.value);
      return;
    }
    if (nativeComposing) {
      composition.current = captureComposition(e.currentTarget, false);
      committed.current = null;
      setDraft(e.target.value);
      return;
    }
    composition.current = null;
    if (draft !== null) setDraft(null);
    if (committed.current !== null) {
      const last = committed.current;
      committed.current = null;
      if (e.target.value === last) return;
    }
    onChange?.(e);
  }

  function handleCompositionEnd(e: CompositionEvent<HTMLInputElement>) {
    if (abandoned.current.has(e.currentTarget)) return;
    const active = composition.current;
    if (active && !sameHistoryEntry(active)) {
      abandonComposition();
      return;
    }
    composition.current = null;
    setDraft(null);
    const next = e.currentTarget.value;
    committed.current = next;
    if (next !== value) {
      onChange?.({ target: e.currentTarget, currentTarget: e.currentTarget });
    }
  }

  return (
    <label className={className ? "source-search " + className : "source-search"}>
      {icon && <Search />}
      <input
        key={inputKey}
        type="search"
        aria-label={label}
        placeholder={label}
        {...props}
        value={draft ?? value}
        onChange={handleChange}
        onCompositionStart={handleCompositionStart}
        onCompositionEnd={handleCompositionEnd}
      />
    </label>
  );
}

export type FactRow = { key?: string; label: string; value: ReactNode };

export function FactList({ rows }: Readonly<{ rows: readonly FactRow[] }>) {
  return (
    <dl className="facts">
      {rows.map(({ key, label: name, value }) => (
        <div key={key ?? name}>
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
}: Readonly<{
  title: string;
  icon: LucideIcon;
  summary?: ReactNode;
  /** Opens or folds it. Left out, it stays as the user has it, also once an error that opened it is gone. */
  open?: boolean;
  children: ReactNode;
}>) {
  const details = useRef<HTMLDetailsElement>(null);
  useLayoutEffect(() => {
    if (open !== undefined && details.current) details.current.open = open;
  }, [open]);
  return (
    <details ref={details} className="section edge-group settings-group">
      <summary>
        <Icon size={16} />
        <span className="group-heading">{title}</span>
        {summary && <small>{summary}</small>}
        <ChevronDown size={15} />
      </summary>
      {children}
    </details>
  );
}

type HeaderLinkProps = { label: string; icon?: LucideIcon } & ({ link: LinkProps } | { onClick: () => void });

export function HeaderLink(props: Readonly<HeaderLinkProps>) {
  const Icon = props.icon;
  const content = (
    <>
      {Icon && <Icon size={14} aria-hidden />}
      {props.label}
      <ArrowUpRight size={14} aria-hidden />
    </>
  );
  return "link" in props ? (
    <a className="text-link" {...props.link}>{content}</a>
  ) : (
    <button type="button" className="text-link" onClick={props.onClick}>{content}</button>
  );
}

export function Section({
  title,
  icon: Icon,
  action,
  children,
}: Readonly<{
  title: ReactNode;
  icon?: LucideIcon;
  action?: ReactNode;
  children: ReactNode;
}>) {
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

export function Identity({ icon, title, children }: Readonly<{ icon: ReactNode; title: ReactNode; children: ReactNode }>) {
  return (
    <div className="identity">
      {icon}
      <div>
        <h2>{title}</h2>
        <div className="under">{children}</div>
      </div>
    </div>
  );
}

export type AlertSeverity = "critical" | "warning" | "info";
type AlertAppearance = { severity: AlertSeverity; state?: string };

export function alertColour({ severity, state }: AlertAppearance) {
  return state === "resolved" ? "gray" : alertTone[severity];
}

export function AlertIcon({ severity, state, size }: AlertAppearance & { size?: number }) {
  const Icon = severity === "info" ? Bell : TriangleExclamationPoint;
  return <Icon aria-hidden className={alertColour({ severity, state })} size={size} />;
}

export function Note({
  children,
  severity,
  title,
  action,
}: Readonly<{
  children?: ReactNode;
  severity?: "warning" | "critical";
  title?: ReactNode;
  action?: ReactNode;
}>) {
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

function linkType(page: Page) {
  if (page === "unifi") return "Gateway";
  if (page === "clients") return "Client";
  if (page === "queries") return "Query";
  const name = newKind(page);
  return name && name.charAt(0).toUpperCase() + name.slice(1);
}

type LinkRowContent = {
  label: ReactNode;
  meta?: ReactNode;
  /** What it leads to is disabled, in other words where it is a text. */
  disabled?: boolean | string;
  icon?: ReactNode;
};

export function LinkRow({
  go,
  page,
  id,
  search,
  tab,
  filters,
  label,
  showType,
  meta = showType ? linkType(page) : undefined,
  disabled,
  icon,
}: Readonly<LinkRowContent & {
  go: Go;
  page: Page;
  id?: string;
  search?: string;
  tab?: NonNullable<Parameters<Go["link"]>[3]>;
  filters?: LiveFilters;
  showType?: boolean;
}>) {
  return (
    <LinkRowAnchor link={go.link(page, id, search, tab, undefined, filters)} icon={icon} label={label} meta={meta} disabled={disabled} />
  );
}

export function LinkRowAnchor({ link, icon, label, meta, disabled }: Readonly<LinkRowContent & { link: LinkProps }>) {
  return (
    <a className="linkrow" {...link}>
      {icon}
      <span>{label}</span>
      {(meta || disabled) && <small>{meta}{meta && disabled && " ·"}{disabled && <DisabledMark>{disabled === true ? undefined : disabled}</DisabledMark>}</small>}
      <ChevronRight size={14} />
    </a>
  );
}

export function QuickActions({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <section className="quick-actions">
      <h3>Quick actions</h3>
      <div>{children}</div>
    </section>
  );
}

export function UnavailableAction({ reason, compact, children }: Readonly<{ reason: ReactNode; compact?: boolean; children: ReactNode }>) {
  return (
    <ActionHint hint={reason} disabled>
      <button type="button" className={compact ? "text-link" : "action secondary"} aria-disabled="true">
        {children}
      </button>
    </ActionHint>
  );
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return value !== null && (typeof value === "object" || typeof value === "function") && "then" in value && typeof value.then === "function";
}

export type ActionProps = {
  label: string;
  hint?: string;
  title: string;
  submit: string;
  submitDisabled?: boolean;
  children: ReactNode;
  apply: () => void | Promise<void>;
  icon?: ReactNode;
  onOpenChange?: (open: boolean) => void;
};

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function runActionSubmit(
  apply: () => void | Promise<void>,
  callbacks: {
    onStartAsync: () => void;
    onDone: () => void;
    onError: (msg: string) => void;
  },
) {
  try {
    const res = apply();
    if (!isPromiseLike(res)) {
      callbacks.onDone();
      return;
    }
    callbacks.onStartAsync();
    void Promise.resolve(res).then(
      () => callbacks.onDone(),
      (err: unknown) => callbacks.onError(errorText(err)),
    );
  } catch (err) {
    callbacks.onError(errorText(err));
  }
}

function ActionDialogBody({
  blocked,
  busy,
  danger,
  submit,
  submitDisabled = false,
  error,
  onSubmit,
  children,
}: Readonly<{
  blocked: boolean;
  busy: boolean;
  danger: boolean;
  submit: string;
  submitDisabled?: boolean;
  error: string;
  onSubmit: () => void;
  children: ReactNode;
}>) {
  if (blocked) {
    return <Dialog.Description>Apply or cancel your changes before deleting this record.</Dialog.Description>;
  }
  const submitClass = danger ? "primary action destructive" : "primary action";
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!busy && !submitDisabled) onSubmit();
      }}
    >
      <SavingFields saving={busy}>{children}</SavingFields>
      {error && (
        <div role="alert">
          <Note severity="warning" title="Action failed">
            {error}
          </Note>
        </div>
      )}
      <div className="editor-footer">
        <Dialog.Close className="secondary action" disabled={busy}>
          Cancel
        </Dialog.Close>
        <button type="submit" className={submitClass} disabled={busy || submitDisabled}>
          {submit}
        </button>
      </div>
    </form>
  );
}

// A centred dialog is for a fixed action with nothing to configure.
export function Action({
  label,
  hint,
  title,
  submit,
  submitDisabled = false,
  children,
  apply,
  danger = false,
  deletesRecord = false,
  icon,
  onOpenChange,
}: ActionProps & { danger?: boolean; deletesRecord?: boolean }) {
  const active = useShellOverlay();
  const [open, setOpen] = useState(false);
  const [blocked, setBlocked] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const sessionEpoch = useRef(0);
  const wasOpenRef = useRef(false);
  const triggerClass = danger ? "action secondary danger" : "action secondary";

  if (!active && (open || busy || error)) {
    if (open) setOpen(false);
    if (busy) setBusy(false);
    if (error) setError("");
  }

  useEffect(() => {
    if (active) {
      wasOpenRef.current = open;
      return;
    }
    sessionEpoch.current += 1;
    if (wasOpenRef.current) {
      wasOpenRef.current = false;
      onOpenChange?.(false);
    }
  }, [active, open, onOpenChange]);

  const handleSubmit = () => {
    const epoch = sessionEpoch.current;
    runActionSubmit(apply, {
      onStartAsync: () => {
        if (sessionEpoch.current !== epoch) return;
        setBusy(true);
        setError("");
      },
      onDone: () => {
        if (sessionEpoch.current !== epoch) return;
        setBusy(false);
        setOpen(false);
      },
      onError: (msg) => {
        if (sessionEpoch.current !== epoch) return;
        setBusy(false);
        setError(msg);
      },
    });
  };

  return (
    <Dialog.Root
      open={active && open}
      onOpenChange={(next) => {
        if (!active) return;
        if (busy && !next) return;
        if (next) setBlocked(deletesRecord && hasDraft());
        setOpen(next);
        setError("");
        onOpenChange?.(next);
      }}
    >
      <ActionHint hint={hint}>
        <Dialog.Trigger className={triggerClass}>
          {icon}
          {label}
        </Dialog.Trigger>
      </ActionHint>
      <Dialog.Portal>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup className="popup editor" finalFocus={active ? undefined : false}>
          <div className="editor-head">
            <Dialog.Title>{blocked ? "Unsaved changes" : title}</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close dialog" disabled={busy}>
              <X />
            </Dialog.Close>
          </div>
          <ActionDialogBody
            blocked={blocked}
            busy={busy}
            danger={danger}
            submit={submit}
            submitDisabled={submitDisabled}
            error={error}
            onSubmit={handleSubmit}
          >
            {children}
          </ActionDialogBody>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/**
 * The fields of a draft that a finished save or reload discards. They are disabled while it runs, so that nothing is
 * typed into them and lost. Disabling takes the focus away: it comes back afterwards, with the caret where it was,
 * unless the user moved on. In a form that goes for its buttons too.
 */
export function SavingFields({
  saving,
  className = "saving-fields",
  ...props
}: Omit<ComponentProps<"fieldset">, "disabled" | "ref"> & { saving: boolean }) {
  const ref = useRef<HTMLFieldSetElement>(null);
  const kept = useRef<{ element: HTMLElement; caret: Parameters<HTMLInputElement["setSelectionRange"]> | null } | null>(null);

  useLayoutEffect(() => {
    const active = document.activeElement;
    if (saving) {
      const scope = ref.current?.form ?? ref.current;
      const within = scope?.contains(active) || (active instanceof HTMLButtonElement && active.form && active.form === scope);
      if (!(active instanceof HTMLElement) || !within) return;
      const text = active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement ? active : null;
      const start = text?.selectionStart ?? null;
      kept.current = {
        element: active,
        caret: start === null ? null : [start, text?.selectionEnd ?? start, text?.selectionDirection ?? undefined],
      };
      return;
    }
    const last = kept.current;
    kept.current = null;
    if (!last || (active && active !== document.body)) return;
    last.element.focus({ preventScroll: true });
    if (last.caret) (last.element as HTMLInputElement | HTMLTextAreaElement).setSelectionRange(...last.caret);
  }, [saving]);

  return (
    <SavingContext.Provider value={saving}>
      <fieldset {...props} ref={ref} className={className} disabled={saving} />
    </SavingContext.Provider>
  );
}

function finishInlineEdit(
  form: HTMLFormElement,
  action: () => void | Promise<void>,
  setBusy: (busy: boolean) => void,
  setError: (error: string) => void,
) {
  form.dataset.finishing = "";
  let asyncPending = false;
  function fail(e: unknown) {
    setError(errorText(e));
    // The message is drawn first, as it takes some of the height.
    if (e instanceof FieldError) requestAnimationFrame(() => revealSetting(form, e.field));
  }
  try {
    const res = action();
    if (isPromiseLike(res)) {
      asyncPending = true;
      setBusy(true);
      setError("");
      void Promise.resolve(res).then(
        () => {
          delete form.dataset.finishing;
          setBusy(false);
          setError("");
        },
        (e: unknown) => {
          delete form.dataset.finishing;
          setBusy(false);
          fail(e);
        },
      );
    } else {
      setError("");
    }
  } catch (e) {
    fail(e);
  } finally {
    if (!asyncPending) delete form.dataset.finishing;
  }
}

/** Where the form for a new record starts. On a touch screen the keyboard would cover the form that was just opened. */
export function firstField(root: ParentNode | null): HTMLElement | null {
  if (typeof window.matchMedia === "function" && window.matchMedia("(hover: none)").matches) return null;
  return root?.querySelector<HTMLElement>('form :is(input, textarea, button:not(.setting-help, .text-link)):not(:disabled, [aria-hidden="true"])') ?? null;
}

/** What a panel over the page shows: the page's notice and its place for buttons are not the panel's. */
export function PanelScope({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <SaveDock.Provider value={null}>
      <UnreachableShown.Provider value={false}>{children}</UnreachableShown.Provider>
    </SaveDock.Provider>
  );
}

function InlineEditFooter({
  form,
  title,
  footerNote,
  shownError,
  errorTitle = "Changes not saved",
  busy,
  submitDisabled,
  submit,
}: Readonly<{
  form: string;
  title?: string;
  footerNote?: ReactNode;
  shownError: string;
  errorTitle?: string;
  busy: boolean;
  submitDisabled: boolean;
  submit: string;
}>) {
  const Bar = title ? "fieldset" : "div";
  return (
    <Bar className="inline-footer" aria-label={title}>
      {footerNote}
      {shownError && (
        <div role="alert">
          <Note severity="warning" title={errorTitle}>
            {shownError}
          </Note>
        </div>
      )}
      {title && <strong>{title}</strong>}
      <button type="reset" form={form} className="action" disabled={busy}>
        Cancel
      </button>
      <button className="primary action" type="submit" form={form} disabled={submitDisabled || busy}>
        {submit}
      </button>
    </Bar>
  );
}

export function InlineEdit({
  title,
  submit = "Apply Changes",
  submitDisabled = false,
  saving = false,
  noValidate = false,
  unsaved,
  dirty,
  cancel,
  apply,
  error: externalError,
  errorTitle,
  footerNote,
  place,
  children,
}: Readonly<{
  /** Where the user is. An error said before they went elsewhere may be settled by the time they return. */
  place?: string;
  /** Which form the buttons belong to, on a page with several. */
  title?: string;
  submit?: string;
  submitDisabled?: boolean;
  /** A save or reload of the draft runs that `apply` didn't start, such as one from a conflict banner. */
  saving?: boolean;
  noValidate?: boolean;
  unsaved?: boolean;
  dirty: boolean;
  cancel: () => void;
  apply: () => void | Promise<void>;
  error?: string;
  errorTitle?: string;
  footerNote?: ReactNode;
  children: ReactNode;
}>) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const clearError = useCallback(() => setError(""), []);
  const [errorPlace, setErrorPlace] = useState(place);
  if (place !== errorPlace) {
    setErrorPlace(place);
    setError("");
  }
  const id = useId();
  const dock = useContext(SaveDock);

  const shownError = externalError || error;
  const locked = busy || saving;
  const footer = dirty && (
    <InlineEditFooter
      form={id}
      title={dock ? title : undefined}
      footerNote={footerNote}
      shownError={shownError}
      errorTitle={errorTitle}
      busy={locked}
      submitDisabled={submitDisabled}
      submit={submit}
    />
  );

  return (
    <form
      id={id}
      className="inline-edit"
      noValidate={noValidate}
      data-unsaved={(unsaved ?? dirty) || undefined}
      onReset={(e) => {
        e.preventDefault();
        // React hands the event on to a form that this one's panel was opened from.
        e.stopPropagation();
        if (!locked) finishInlineEdit(e.currentTarget, cancel, setBusy, setError);
      }}
      onInvalidCapture={(e) => {
        const group = (e.target as HTMLElement).closest("details");
        if (group) group.open = true;
      }}
      onChange={() => setError("")}
      onSubmit={(e) => {
        e.preventDefault();
        e.stopPropagation();
        if (dirty && !submitDisabled && !locked) {
          finishInlineEdit(e.currentTarget, apply, setBusy, setError);
        }
      }}
    >
      <ClearErrorContext.Provider value={clearError}>
        <SavingFields saving={locked}>{children}</SavingFields>
      </ClearErrorContext.Provider>
      {dock ? createPortal(footer, dock) : footer}
    </form>
  );
}

/** A menu can launch a panel and close without unmounting the panel or losing return focus. */
export type PanelLauncher = {
  handle: Dialog.Handle<unknown>;
  returnFocus: React.RefObject<HTMLButtonElement | null>;
};

/** A panel that opens at an address of its own. */
export interface PanelRoute {
  open: boolean;
  link: LinkProps;
  close: () => void;
}

/** Runs `started` when the address opens or closes the panel, however it came to it. */
function usePanelRoute(open: boolean | undefined, started: (open: boolean) => void) {
  const run = useEffectEvent(started);
  const before = useRef(false);
  useEffect(() => {
    if (open === undefined || open === before.current) return;
    before.current = open;
    run(open);
  }, [open]);
}

function PanelTrigger({ label, icon, hint, link, className, suspended, unsaved }: Readonly<{
  label: string;
  icon?: ReactNode;
  hint?: string;
  link?: LinkProps;
  className: string;
  suspended: boolean;
  unsaved: boolean;
}>) {
  return (
    <ActionHint hint={hint}>
      {link ? (
        <a className={className} {...link}>
          {icon}
          {label}
        </a>
      ) : (
        <Dialog.Trigger disabled={suspended} data-unsaved={unsaved || undefined} className={className}>
          {icon}
          {label}
        </Dialog.Trigger>
      )}
    </ActionHint>
  );
}

/**
 * Inspector-style overlay dialog for actions with configuration inputs. Awaits async `apply`
 * handlers and keeps the panel open when an error is thrown so `InlineEdit` renders the message.
 */
export function PanelAction({
  label,
  hint,
  title,
  submit,
  children,
  apply,
  compact,
  primary = false,
  launcher,
  submitDisabled,
  icon,
  onOpen,
  onOpenChange,
  unsaved = false,
  suspended = false,
  route,
  errorTitle,
}: ActionProps & { errorTitle?: string; route?: PanelRoute; launcher?: PanelLauncher; compact?: boolean; primary?: boolean; onOpen?: () => void; unsaved?: boolean; suspended?: boolean }) {
  const active = useShellOverlay();
  const [selfOpen, setSelfOpen] = useState(false);
  const open = route ? route.open && (active || suspended) : selfOpen;
  const [busy, setBusy] = useState(false);
  const sessionEpoch = useRef(0);
  const wasOpenRef = useRef(false);
  const discard = useScopedDiscardDialog();

  if (!active && (open || busy)) {
    if (open && !suspended) setSelfOpen(false);
    if (busy) setBusy(false);
  }

  useEffect(() => {
    if (active) {
      wasOpenRef.current = open;
      return;
    }
    sessionEpoch.current += 1;
    if (wasOpenRef.current && !suspended) {
      wasOpenRef.current = false;
      onOpenChange?.(false);
    }
  }, [active, open, onOpenChange, suspended]);

  usePanelRoute(route ? open : undefined, (next) => {
    if (next) {
      discard.reset();
      onOpen?.();
    }
    onOpenChange?.(next);
  });

  function setPanelOpen(next: boolean) {
    if (next === open) return;
    if (route) {
      discard.beginClose();
      route.close();
      return;
    }
    if (next) {
      discard.reset();
      onOpen?.();
    } else {
      discard.beginClose();
    }
    setSelfOpen(next);
    onOpenChange?.(next);
  }

  const visible = active && open && !suspended;
  const buttonClass = primary ? "action primary" : "action secondary";

  return (
    <Dialog.Root
      handle={launcher?.handle}
      open={visible}
      disablePointerDismissal
      onOpenChange={(next, details) => {
        if (!active || suspended || (busy && !next)) return;
        if (next || !unsaved) setPanelOpen(next);
        else if (!discard.guard(() => setPanelOpen(false))) details.cancel();
      }}
    >
      {!launcher && (
        <PanelTrigger
          label={label}
          icon={icon}
          hint={hint}
          link={suspended ? undefined : route?.link}
          className={compact ? "text-link" : buttonClass}
          suspended={suspended}
          unsaved={active && suspended && unsaved}
        />
      )}
      <Dialog.Portal container={document.querySelector<HTMLElement>(".console") ?? undefined}>
        <Dialog.Popup
          ref={discard.popupRef}
          className="inspector dependency action-panel"
          initialFocus={(opened) => opened === "touch" || (firstField(discard.bodyRef.current) ?? true)}
          finalFocus={active ? launcher?.returnFocus : false}
          onFocusCapture={discard.onFocusCapture}
        >
          <div className="panel-head">
            <Dialog.Title render={<strong />}>{title}</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close details" disabled={busy}>
              <X />
            </Dialog.Close>
          </div>
          <div ref={discard.bodyRef} className="tab-body">
            <PanelScope>
              <InlineEdit
                dirty
                unsaved={unsaved}
                submit={submit}
                submitDisabled={submitDisabled}
                errorTitle={errorTitle}
                cancel={() => {
                  if (!busy) setPanelOpen(false);
                }}
                apply={async () => {
                  const epoch = sessionEpoch.current;
                  setBusy(true);
                  try {
                    await apply();
                    if (sessionEpoch.current === epoch) setPanelOpen(false);
                  } finally {
                    if (sessionEpoch.current === epoch) setBusy(false);
                  }
                }}
              >
                <div className="section">{children}</div>
              </InlineEdit>
            </PanelScope>
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
      {discard.dialog}
    </Dialog.Root>
  );
}
