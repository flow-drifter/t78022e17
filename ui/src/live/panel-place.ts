/** Where a panel's open tab is scrolled to, and the headings of its open folds. */
export interface PanelPlace {
  tab: string | undefined;
  top: number;
  folds: ReadonlySet<string>;
}

const panelOf = () => document.querySelector<HTMLElement>("aside.inspector");

/** The part of the panel that scrolls: the open tab, or a body without tabs. */
const openBody = (panel: HTMLElement | null) =>
  panel?.querySelector<HTMLElement>(".tab-body:not([inert], [hidden]), .panel-body:not(:has(.tab-body))");

/** A heading without what differs between records: the count in brackets, or the state and time beside it. */
function foldName(fold: HTMLDetailsElement): string {
  const summary = fold.querySelector("summary");
  const title = summary?.querySelector("strong") ?? summary?.querySelector("span") ?? summary;
  return title?.textContent.split(" (", 1)[0]?.trim() ?? "";
}

/** The folds by their headings. Of several with one heading, such as one for each provider, each counts by its place. */
function foldsOf(body: HTMLElement): [name: string, fold: HTMLDetailsElement][] {
  const counts = new Map<string, number>();
  return Array.from(body.querySelectorAll("details"), (fold) => {
    const name = foldName(fold);
    const count = (counts.get(name) ?? 0) + 1;
    counts.set(name, count);
    return [`${name} ${count}`, fold];
  });
}

export function readPanelPlace(): PanelPlace | undefined {
  const body = openBody(panelOf());
  if (!body) return undefined;
  const folds = new Set(foldsOf(body).flatMap(([name, { open }]) => (open ? [name] : [])));
  return { tab: body.dataset.panel, top: body.scrollTop, folds };
}

/**
 * Opens the record that the panel now shows at the same place, as its parts arrive. `left` runs when the user goes
 * elsewhere in the panel. Until then the place counts for the records after this one too, which may be longer.
 */
export function keepPanelPlace({ tab, top, folds }: PanelPlace, left: () => void): (() => void) | undefined {
  const panel = panelOf();
  if (!panel) return undefined;
  const placed = new WeakSet<HTMLDetailsElement>();
  const listening = new AbortController();
  const observer = new MutationObserver(place);
  const stop = () => {
    observer.disconnect();
    listening.abort();
  };
  function place() {
    const body = openBody(panel);
    // A record without this tab shows its first one.
    if (!body || body.dataset.panel !== tab) return;
    for (const [name, fold] of foldsOf(body)) {
      if (placed.has(fold)) continue;
      placed.add(fold);
      // One that opened by itself shows a problem, and stays open.
      if (folds.has(name)) fold.open = true;
    }
    body.scrollTop = top;
    if (!body.querySelector(".loading, .placeholder")) observer.disconnect();
  }
  for (const type of ["wheel", "touchmove", "pointerdown", "keydown", "focusin"]) {
    panel.addEventListener(
      type,
      (event) => {
        // The title and its buttons stay where they are, and the arrow keys there go to the next record.
        if (!(event.target as Element).closest(".panel-body")) return;
        stop();
        left();
      },
      { passive: true, signal: listening.signal },
    );
  }
  observer.observe(panel, { childList: true, subtree: true });
  place();
  return stop;
}
