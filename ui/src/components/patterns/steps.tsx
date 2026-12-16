// A settings form laid out by what its object does (DESIGN §6.8 "Steps"): cards that say what each
// part does with the values in effect, drawn in the order things happen where there is one, and
// the settings of the chosen card beside them. The cards are links (the part is in the address), so Back, reload and a
// shared link keep the part open.
//
// Every part stays mounted, out of sight while another is shown: the form is one draft, and a
// problem's link finds its field in any part (`focusField`).
import * as React from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { ArrowDownIcon, TriangleAlertIcon, type LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";
import { DraftScope, useDraft } from "./drafts";

/** A part of an object's settings, whatever the object: its name, its icon, and the settings in it by path (each with what is inside it). */
export interface Part {
  title: string;
  icon: LucideIcon;
  paths: readonly string[];
}

/** The part a setting is in, by the setting's path. */
export const partOf = <K extends string>(parts: Record<K, Part>, path: string): K | undefined => (Object.keys(parts) as K[]).find((k) => parts[k].paths.some((p) => path === p || path.startsWith(`${p}.`)));

export interface StepCard {
  /** The part's id: its `Step`, and `?step=` in the address. */
  id: string;
  title: string;
  icon: LucideIcon;
  /** What it does now, in a sentence of the values in effect. */
  says: React.ReactNode;
  /** How many of its settings are overridden. */
  overridden?: number;
  /** Validation errors inside it. */
  errors?: number;
  /** One of its settings has a warning, said beside it. */
  warned?: boolean;
  /** It holds unsaved changes. */
  dirty?: boolean;
}

/** Cards that belong together; `order` draws them as steps that follow each other. A list inside `cards` is what happens at the same time. */
export interface StepLane {
  title?: string;
  order?: boolean;
  /** Where the steps lead: "Reply to the device". */
  ends?: string;
  cards: (StepCard | StepCard[])[];
}

interface Open {
  step: string;
  /** Says whether a part's controls hold text that is not in the form yet, by the part's `key`. */
  hold: (key: string, step: string, held: boolean) => void;
}
const Open = React.createContext<Open | null>(null);
const REVEAL = "picket:reveal-step";

/** Whether the code runs inside a chosen part: its sections are shown whole, not collapsed (`patterns/form.tsx`). */
export const useInStep = () => React.useContext(Open) !== null;

/**
 * Focuses a form's field, opening the part it is in first when that is out of sight. What every
 * link to a field uses (the error summary, a search result).
 */
export function focusField(el: HTMLElement) {
  const part = el.closest<HTMLElement>("[data-step]");
  if (part?.hidden) part.dispatchEvent(new CustomEvent(REVEAL, { bubbles: true, detail: { step: part.dataset.step, field: el.id } }));
  else el.focus();
}

/** One part's settings. Outside `Steps` (a page that creates the object shows every part) it is its content alone. */
export function Step({ id, children }: Readonly<{ id: string; children: React.ReactNode }>) {
  const open = React.useContext(Open);
  return open === null ? (
    <>{children}</>
  ) : (
    <Part id={id} open={open}>
      {children}
    </Part>
  );
}

function Part({ id, open, children }: Readonly<{ id: string; open: Open; children: React.ReactNode }>) {
  const key = React.useId();
  const [held, setHeld] = React.useState(false);
  const { hold } = open;
  // The form around it hears of the draft too.
  useDraft(held);
  React.useEffect(() => {
    if (!held) return;
    hold(key, id, true);
    return () => hold(key, id, false);
  }, [held, hold, key, id]);
  return (
    <div data-step={id} hidden={open.step !== id} className="space-y-4">
      <DraftScope onDirty={setHeld}>{children}</DraftScope>
    </div>
  );
}

/** Whether text inside the element is selected. */
function isSelecting(el: Element): boolean {
  const s = window.getSelection();
  return s !== null && !s.isCollapsed && s.containsNode(el, true);
}

function Card({ card, current, held }: Readonly<{ card: StepCard; current: boolean; /** A control in it holds text that is not in the form yet. */ held: boolean }>) {
  const { icon: Icon, errors = 0, overridden = 0 } = card;
  return (
    <Link
      to="."
      search={((prev: Record<string, unknown>) => ({ ...prev, step: card.id })) as never}
      resetScroll={false}
      // What a card says can be selected and copied: a drag over it is not a drag of the link, nor a choice of the card.
      draggable={false}
      onClick={(e) => e.detail > 0 && isSelecting(e.currentTarget) && e.preventDefault()}
      aria-current={current ? "true" : undefined}
      data-slot="step-card"
      className={cn("flex min-w-0 flex-1 select-text items-start gap-2.5 rounded-lg border bg-card p-2.5 transition-colors hover:border-primary", errors > 0 && "border-critical", current && "border-primary bg-primary/5 ring-1 ring-primary")}
    >
      <span className="flex size-7 shrink-0 items-center justify-center rounded-md bg-primary/10 text-primary">
        <Icon className="size-4" aria-hidden />
      </span>
      <span className="min-w-0 flex-1 self-center">
        <span className="block text-body leading-tight font-semibold">{card.title}</span>
        {/* Narrow, the cards are the way to a part: what each does now would push its settings off the screen. */}
        <span className="mt-0.5 hidden text-small wrap-anywhere text-muted-foreground @lg:block">{card.says}</span>
        {(errors > 0 || card.warned || card.dirty || held || overridden > 0) && (
          <span className="mt-0.5 flex flex-wrap gap-x-2 text-caption font-medium">
            {errors > 0 && <span className="text-critical-foreground">{errors === 1 ? "1 problem" : `${errors} problems`}</span>}
            {card.warned && (
              <span className="flex items-center gap-1 text-attention-foreground">
                <TriangleAlertIcon className="size-3" aria-hidden /> Warning
              </span>
            )}
            {held ? <span className="text-attention-foreground">Unfinished entry</span> : card.dirty && <span>Unsaved</span>}
            {overridden > 0 && <span>{overridden} overridden</span>}
          </span>
        )}
      </span>
    </Link>
  );
}

function Lane({ lane, current, held }: Readonly<{ lane: StepLane; current: string; held: string[] }>) {
  const List = lane.order ? "ol" : "ul";
  return (
    <div className="space-y-1.5">
      {lane.title && <h3 className="text-small font-medium text-muted-foreground">{lane.title}</h3>}
      <List aria-label={lane.title} className={cn("grid grid-cols-2 gap-2 @2xl:grid-cols-3 @4xl:grid-cols-1", lane.order && "@4xl:gap-0")}>
        {lane.cards.map((c, i) => {
          const together = Array.isArray(c);
          return (
            <li key={together ? c.map((x) => x.id).join() : c.id} className={cn("flex min-w-0 flex-col", together && "col-span-2 @4xl:col-span-1")}>
              {lane.order && i > 0 && <span className="mx-auto hidden h-3 w-px shrink-0 bg-primary/50 @4xl:block" aria-hidden />}
              {together ? (
                <div className="rounded-lg border border-dashed p-1.5">
                  <span className="block px-1 pb-1 text-caption text-muted-foreground">At the same time</span>
                  <ul className="grid grid-cols-2 gap-1.5 @4xl:grid-cols-1">
                    {c.map((x) => (
                      <li key={x.id} className="flex min-w-0 flex-col">
                        <Card card={x} current={x.id === current} held={held.includes(x.id)} />
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <Card card={c} current={c.id === current} held={held.includes(c.id)} />
              )}
            </li>
          );
        })}
      </List>
      {lane.ends && (
        <p className="hidden flex-col items-center text-small text-muted-foreground @4xl:flex">
          <ArrowDownIcon className="size-4 text-primary/70" aria-hidden />
          {lane.ends}
        </p>
      )}
    </div>
  );
}

/**
 * The cards and, beside them (below them on a narrow page), the settings of the chosen one: the first
 * until the address names another.
 */
export function Steps({
  label,
  lanes,
  children,
}: Readonly<{
  /** The cards' accessible name: "What this profile does". */
  label: string;
  lanes: StepLane[];
  children: React.ReactNode;
}>) {
  const search: { step?: unknown } = useSearch({ strict: false });
  const navigate = useNavigate();
  const cards = lanes.flatMap((l) => l.cards.flat());
  const current = (cards.find((c) => c.id === search.step) ?? cards[0])?.id ?? "";
  const [held, setHeld] = React.useState<Record<string, string>>({});
  const hold = React.useCallback((key: string, step: string, on: boolean) => setHeld(({ [key]: _, ...rest }) => (on ? { ...rest, [key]: step } : rest)), []);
  const open = React.useMemo(() => ({ step: current, hold }), [current, hold]);
  const root = React.useRef<HTMLDivElement>(null);
  const wanted = React.useRef<string | null>(null);
  React.useEffect(() => {
    const el = root.current;
    if (!el) return;
    const reveal = (e: Event) => {
      const { step, field } = (e as CustomEvent<{ step: string; field: string }>).detail;
      wanted.current = field;
      void navigate({ to: ".", search: ((prev: Record<string, unknown>) => ({ ...prev, step })) as never, replace: true, resetScroll: false });
    };
    el.addEventListener(REVEAL, reveal);
    return () => el.removeEventListener(REVEAL, reveal);
  }, [navigate]);
  // The part is open now: focus the field the link named.
  React.useEffect(() => {
    const field = wanted.current && document.getElementById(wanted.current);
    if (!field || field.closest<HTMLElement>("[data-step]")?.hidden) return;
    wanted.current = null;
    field.focus();
  }, [current]);
  // Beside the cards, the open part stays in view while they are scrolled through (it is sticky), and
  // one taller than the window scrolls by itself, so neither waits for the other's end. Below the
  // cards, on a narrow page, choosing one brings its settings into view.
  const parts = React.useRef<HTMLDivElement>(null);
  const shown = React.useRef(current);
  React.useEffect(() => {
    if (shown.current === current) return;
    shown.current = current;
    const el = parts.current;
    if (!el || search.step !== current) return;
    el.scrollTop = 0;
    const { top } = el.getBoundingClientRect();
    if (top < 0 || top > window.innerHeight / 2) el.scrollIntoView({ block: "start" });
  }, [current, search.step]);
  return (
    <div ref={root} className="@container">
      <div className="grid items-start gap-4 @4xl:grid-cols-[17rem_minmax(0,1fr)]">
        <nav aria-label={label} className="min-w-0 space-y-3">
          {lanes.map((l) => (
            <Lane key={l.cards.flat()[0]?.id} lane={l} current={current} held={Object.values(held)} />
          ))}
        </nav>
        <div ref={parts} className="min-w-0 scroll-mt-16 space-y-4 @4xl:sticky @4xl:top-15 @4xl:-m-1 @4xl:max-h-[calc(100dvh-8.5rem)] @4xl:overflow-y-auto @4xl:p-1 @4xl:[scrollbar-width:thin]">
          <Open value={open}>{children}</Open>
        </div>
      </div>
    </div>
  );
}
