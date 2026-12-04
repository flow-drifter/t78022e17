import * as React from "react";
import { Link, useSearch } from "@tanstack/react-router";
import { cn } from "@/lib/utils";

export interface ObjectTab<T extends string> {
  id: T;
  label: string;
  groupStart?: boolean;
  /**
   * A figure beside the label: how many are inside. Null: not read yet (shown as nothing). A count
   * that is not exact says so: `atLeast` when the read behind it stopped at its bound, `unknown`
   * (with why) when it could not be read. Neither is shown as a plain number or as nothing (#130).
   */
  count?: number | null | TabCount;
}

export type TabCount = { atLeast: number } | { unknown: string };

function Count({ count }: { count: number | TabCount }) {
  const pill = "rounded-full bg-muted px-1.5 text-caption tabular-nums";
  if (typeof count === "number") return <span className={pill}>{count}</span>;
  if ("atLeast" in count)
    return (
      <span className={pill} title={`At least ${count.atLeast.toLocaleString("en-US")}`}>
        <span aria-hidden>{count.atLeast.toLocaleString("en-US")}+</span>
        <span className="sr-only">at least {count.atLeast.toLocaleString("en-US")}</span>
      </span>
    );
  return (
    <span className={pill} title={count.unknown}>
      <span aria-hidden>?</span>
      <span className="sr-only">{count.unknown}</span>
    </span>
  );
}

/** The tab the URL names (`?tab=`), or the first when it names none or one that does not exist. */
export function useTab<T extends string>(tabs: readonly ObjectTab<T>[]): T {
  const search: { tab?: unknown } = useSearch({ strict: false });
  const fallback = tabs[0];
  if (!fallback) throw new Error("useTab requires at least one tab");
  return tabs.find((t) => t.id === search.tab)?.id ?? fallback.id;
}

/**
 * The tabs of an object or a collection page (DESIGN §3). The open tab is in the URL as `?tab=`
 * (the first tab is the bare address), so Back, reload and a shared link land on it, and each
 * tab is a link that opens in a new browser tab. Arrow keys move between tabs.
 *
 * The page renders the open tab's content itself, inside `tabPanelProps(id)`.
 */
export function ObjectTabs<T extends string>({
  tabs,
  value,
  label,
  reset,
  className,
}: {
  tabs: readonly ObjectTab<T>[];
  value: T;
  label: string;
  /** URL state that belongs to one tab (a filter only that tab has, an open record): a tab change drops these keys. */
  reset?: readonly string[];
  className?: string;
}) {
  const list = React.useRef<HTMLDivElement>(null);
  const onKeyDown = (e: React.KeyboardEvent) => {
    const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!step && e.key !== "Home" && e.key !== "End") return;
    const items = Array.from(list.current?.querySelectorAll<HTMLElement>("[role=tab]") ?? []);
    const at = items.indexOf(document.activeElement as HTMLElement);
    const next = e.key === "Home" ? 0 : e.key === "End" ? items.length - 1 : (at + step + items.length) % items.length;
    e.preventDefault();
    items[next]?.focus();
    items[next]?.click();
  };
  // The open tab is in view: on a phone the strip is one line that scrolls inside its own box
  // (a tab that says "· unsaved" or "· 2 problems" must not push the others onto a second line),
  // so the tab a link or Back lands on is brought into it.
  // Only the strip's own scroll moves: the window stays where Back, a reload or a link to a
  // section (`#files`) put it.
  React.useEffect(() => {
    const strip = list.current;
    const tab = strip?.querySelector<HTMLElement>("[role=tab][aria-selected=true]");
    if (!strip || !tab) return;
    const reveal = () => {
      if (strip.scrollWidth <= strip.clientWidth) return;
      const box = strip.getBoundingClientRect();
      const at = tab.getBoundingClientRect();
      if (at.left < box.left) strip.scrollLeft -= box.left - at.left;
      else if (at.right > box.right) strip.scrollLeft += at.right - box.right;
    };
    reveal();
    const observer = new ResizeObserver(reveal);
    observer.observe(strip);
    for (const item of strip.querySelectorAll('[role="tab"]')) observer.observe(item);
    return () => observer.disconnect();
  }, [value, tabs.length]);
  return (
    <div
      ref={list}
      role="tablist"
      aria-label={label}
      onKeyDown={onKeyDown}
      // The rule under the tabs is drawn inside the strip, so the open tab's own rule sits on it
      // without reaching outside a box that scrolls.
      className={cn("flex gap-1 shadow-[inset_0_-1px_0_var(--color-border)] overflow-x-auto max-sm:[scrollbar-width:none] sm:flex-wrap", className)}
      data-slot="object-tabs"
    >
      {tabs.map((t, i) => {
        const selected = t.id === value;
        return (
          <Link
            key={t.id}
            to="."
            search={((prev: Record<string, unknown>) => ({ ...prev, ...Object.fromEntries((reset ?? []).map((k) => [k, undefined])), tab: i === 0 ? undefined : t.id })) as never}
            role="tab"
            id={`tab-${t.id}`}
            aria-selected={selected}
            aria-controls={selected ? `tabpanel-${t.id}` : undefined}
            tabIndex={selected ? 0 : -1}
            className={cn(
              "inline-flex min-h-9 shrink-0 items-center gap-1.5 border-b-2 px-3 py-1.5 text-body whitespace-nowrap transition-colors focus-visible:-outline-offset-2 max-sm:px-2.5",
              selected ? "border-primary font-medium text-foreground" : "border-transparent text-muted-foreground hover:text-foreground",
              t.groupStart && "relative before:absolute before:inset-y-2 before:-start-0.5 before:border-s",
            )}
          >
            {t.label}
            {t.count !== undefined && t.count !== null && <Count count={t.count} />}
          </Link>
        );
      })}
    </div>
  );
}

/** The attributes of the element that holds a tab's content. */
export function tabPanelProps(id: string) {
  return { role: "tabpanel", id: `tabpanel-${id}`, "aria-labelledby": `tab-${id}`, tabIndex: 0 } as const;
}
