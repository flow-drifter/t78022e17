// Whose save a manual feed's run, file read or status is (feeds.md §1, api.md §7), for its editor.
//
// A version is a hash of the text: it repeats when a text comes back, so it doesn't order saves.
// core's order is the save time, and core says it everywhere: `PUT feeds/{id}/file`, the appends
// and the imports return it as `saved_at`, a run carries it as `updated_at` (its `feed_run` event
// as `saved_at`), and a file read and the feed's status as `saved_at`. One save time, one save: so
// everything is placed by time alone, and the page only needs the newest save it knows of. A
// recovery is the one step back: core keeps a recovered file's own save time, so the page forgets
// what it knew and takes the file read after it (`replaced`). A read sent before the recovery says
// what the recovery replaced: it is discarded (`era`), and a write sent before it is checked
// against the file read after it (`pageWrite`).
//
// A run, file read or status that arrives while a write of the page is in flight may be of that
// write, whose time the page doesn't know yet: it isn't placed then (`placeable`). A write's
// answer is taken in the same step as the line counts it done (`pageWrite`), so nothing is placed
// in between against a line without it. A write that ends without a save to wait for (it failed,
// or changed nothing) has open editors read the runs again, so another writer's save reported
// meanwhile still shows.
import { timeOrder } from "@/lib/format";

/** A save core holds: its version and save time (both null while the feed has no file). */
export interface Save {
  version: string | null;
  at: string | null;
}

/** A save of the page that changed the file (the editor's or an import's), told to every open editor of the feed. */
export interface SaveNotice {
  version: string;
  at: string | null;
  /** The saved text, when the page has it (an editor's save; an import's file is core's to build). */
  content: string | null;
}

/**
 * The unreadable file metadata displayed on the recovery screen: pinned once shown so background
 * `/file` or `/status` reads cannot silently advance the displayed version or `base_version` for
 * direct replacement or `Import… -> Replace` until an explicit reload/retry, a successful save or
 * import, or a genuine instance replacement (`replaced`).
 */
export interface RecoveryBase {
  version: string;
  saved_at: string | null;
  size: number | null;
  message: string;
}

/**
 * What a manual feed's page knows of its saves: the newest one, and the page's writes in flight.
 * Held by the feed's page, so an editor reopened on another tab (even while a save is in flight)
 * still knows it, and dropped with the page.
 */
export interface Line {
  /** The newest save the page knows of; null until the editor opens or the page saves. */
  newest: Save | null;
  /** The page's writes in flight. */
  writes: number;
  listeners: Set<(n: SaveNotice) => void>;
  /**
   * Told when a write of the page ends without a save to wait for (it failed, changed nothing, or
   * its answer couldn't be taken): what core reported while it was in flight wasn't placed, so
   * each open editor reads the runs again.
   */
  rechecks: Set<() => void>;
  /** Changed saves of the page recorded so far (`recordSave`). */
  recorded: number;
  /** Told when a recovery replaced core's data (`replaced`): each open editor reads the file again (`reread`: a read already out is sent again, as a save's answer told of the recovery). */
  replacements: Set<(reread: boolean) => void>;
  /** Replacements so far (`replaced`): a read that lands in a later era than it was sent in is of what a recovery replaced. */
  era: number;
}

export { timeOrder };

export function createLine(): Line {
  const l: Line = { newest: null, writes: 0, listeners: new Set(), rechecks: new Set(), recorded: 0, replacements: new Set(), era: 0 };
  recoverySlots.set(l, { id: ++nextLineId, base: null, editorBase: null, editorOwner: null, listeners: new Set(), displayedListeners: new Set() });
  return l;
}

/** True while nothing core reports can be of a write of the page whose answer hasn't arrived. */
export function placeable(l: Line): boolean {
  return l.writes === 0;
}

/**
 * Takes a save core reports (a run, an event, a file read, the status, a write's answer): it
 * becomes the newest when it is later than every save the page knew. Returns whether it did.
 */
export function learn(l: Line, s: Save): boolean {
  if (l.newest && timeOrder(s.at, l.newest.at) <= 0) return false;
  l.newest = { version: s.version, at: s.at };
  return true;
}

/** True when the newest save the page knows of is later than `base` (a text's save). */
export function movedPast(l: Line, base: string | null | undefined): boolean {
  return !!l.newest && timeOrder(l.newest.at, base) > 0;
}

/**
 * One write of the page (a save, an import): `send` makes it; `landed` takes its answer in the
 * same step as the line counts it done (learn it, tell the editors), so no run or file read is
 * placed in between against a line without it. A write that records no save (`recordSave`) starts
 * no wait whose polls would place what came meanwhile: the editors read the runs again then.
 *
 * A write that a recovery overtook (sent before it, answered after) may have saved before the
 * recovery, which then discarded the save; or after it, and the save stands. Once it is taken, the
 * page does as after the recovery again (`replaced`): each open editor reads the file, which says
 * which (and, while it waits for the save's run, ends the wait if the save is gone).
 */
export async function pageWrite<R, T>(l: Line, send: () => Promise<R>, landed: (r: R) => T): Promise<T> {
  const era = l.era;
  l.writes++;
  let r: R;
  try {
    r = await send();
  } catch (e) {
    l.writes--;
    recheck(l);
    throw e;
  }
  l.writes--;
  const recorded = l.recorded;
  try {
    return landed(r);
  } finally {
    if (l.era !== era) replaced(l, true);
    else if (l.recorded === recorded) recheck(l);
  }
}

function recheck(l: Line): void {
  for (const f of [...l.rechecks]) f();
}

/** A changed save of the page landed: the line takes it and every open editor of the feed hears of it. */
export function recordSave(l: Line, n: SaveNotice): void {
  l.recorded++;
  learn(l, { version: n.version, at: n.at });
  for (const f of [...l.listeners]) f(n);
}

interface RecoverySlot {
  id: number;
  base: RecoveryBase | null;
  editorBase: { version: string | null } | null;
  editorOwner: symbol | null;
  listeners: Set<() => void>;
  displayedListeners: Set<() => void>;
}

export interface FeedRepairNotice {
  version: string;
  savedAt: string | null;
  changed: boolean;
}

interface RecoverySubscriber {
  line: Line;
  fn: (ev: FeedRepairNotice) => void;
}

let nextLineId = 0;

/** Per-page recovery and displayed-base state scoped to each `Line` instance's lifetime without adding enumerable keys to `Line`. */
const recoverySlots = new WeakMap<Line, RecoverySlot>();
/** Live feed pages by feed id, so a repair/import started on an earlier page reconciles with the page now open. */
const activeFeedLines = new Map<string, Set<Line>>();
/** Currently mounted recovery editors by feed id, so completed imports let live drafts carry over instead of unmounting them. */
const mountedRecoverySubscribers = new Map<string, Set<RecoverySubscriber>>();

function recoverySlot(l: Line): RecoverySlot {
  let slot = recoverySlots.get(l);
  if (!slot) {
    slot = { id: ++nextLineId, base: null, editorBase: null, editorOwner: null, listeners: new Set(), displayedListeners: new Set() };
    recoverySlots.set(l, slot);
  }
  return slot;
}

/** Registers a mounted feed page's `Line` for cross-navigation repair reconciliation. */
export function registerFeedLine(feedId: string, l: Line): () => void {
  let set = activeFeedLines.get(feedId);
  if (!set) {
    set = new Set();
    activeFeedLines.set(feedId, set);
  }
  set.add(l);
  return () => {
    set.delete(l);
    if (set.size === 0) activeFeedLines.delete(feedId);
  };
}

/** Subscribes a mounted recovery editor to completed import/repair notifications for `feedId`. */
export function subscribeFeedRepaired(feedId: string, line: Line, fn: (ev: FeedRepairNotice) => void): () => void {
  let set = mountedRecoverySubscribers.get(feedId);
  if (!set) {
    set = new Set();
    mountedRecoverySubscribers.set(feedId, set);
  }
  const entry: RecoverySubscriber = { line, fn };
  set.add(entry);
  return () => {
    set.delete(entry);
    if (set.size === 0) mountedRecoverySubscribers.delete(feedId);
  };
}

function lineHasNewerObservation(l: Line, savedAt: string): boolean {
  if (movedPast(l, savedAt)) return true;
  const pinnedAt = getRecoveryBase(l)?.saved_at;
  return Boolean(pinnedAt && timeOrder(pinnedAt, savedAt) > 0);
}

/** True when `origin` or any mounted page of `feedId` has already observed a save (verified or pinned unreadable) strictly newer than `savedAt`. */
export function hasNewerFeedObservation(feedId: string, origin: Line, savedAt: string | null | undefined): boolean {
  if (!savedAt) return false;
  if (lineHasNewerObservation(origin, savedAt)) return true;
  const lines = activeFeedLines.get(feedId);
  if (!lines) return false;
  for (const l of lines) {
    if (lineHasNewerObservation(l, savedAt)) return true;
  }
  return false;
}

/** True when any mounted page of `feedId` currently holds a pinned recovery base. */
export function hasAnyPinnedRecovery(feedId: string): boolean {
  const lines = activeFeedLines.get(feedId);
  if (!lines) return false;
  for (const l of lines) {
    if (getRecoveryBase(l) !== null) return true;
  }
  return false;
}

/**
 * Reconciles a completed manual-file import/repair with every open page for `feedId`:
 * - mounted recovery editors recheck the repaired file while preserving any live draft,
 * - open pages pinned in recovery without a mounted recovery editor (e.g. on another tab) clear
 *   their stale recovery pin,
 * - other open pages learn of changed saves via `recordSave`.
 */
export function notifyFeedRepaired(
  feedId: string,
  origin: Line,
  ev: FeedRepairNotice,
  opts?: { skipOrigin?: boolean },
): { handledByMounted: boolean } {
  const subs = [...(mountedRecoverySubscribers.get(feedId) ?? [])];
  const handledLines = new Set<Line>();
  let handledCount = 0;
  for (const sub of subs) {
    if (opts?.skipOrigin && sub.line === origin) continue;
    handledLines.add(sub.line);
    handledCount++;
    sub.fn(ev);
  }
  const lines = new Set<Line>(activeFeedLines.get(feedId) ?? []);
  lines.add(origin);
  for (const l of lines) {
    if (!(opts?.skipOrigin && l === origin) && !handledLines.has(l) && getRecoveryBase(l) !== null) {
      replaceRecoveryBase(l, null);
    }
    if (l !== origin && ev.changed && !movedPast(l, ev.savedAt)) {
      recordSave(l, { version: ev.version, at: ev.savedAt, content: null });
    }
  }
  return { handledByMounted: handledCount > 0 };
}

/** Stable per-page identifier for a feed page's `Line` (distinct across full page departures/returns, stable across tab switches). */
export function lineId(l: Line): number {
  return recoverySlots.get(l)?.id ?? 0;
}

function notifyDisplayed(slot: RecoverySlot): void {
  for (const f of slot.displayedListeners) f();
}

function notifyRecovery(slot: RecoverySlot): void {
  for (const f of slot.listeners) f();
  notifyDisplayed(slot);
}

/** The pinned unreadable-file recovery metadata for this feed page, or null when not in recovery. */
export function getRecoveryBase(l: Line): RecoveryBase | null {
  return recoverySlots.get(l)?.base ?? null;
}

/** The file version currently displayed by this page's recovery screen or mounted editor (including stale `baseOverride`/drafts), or null when none is displayed. */
export function getDisplayedBase(l: Line): { version: string | null } | null {
  const slot = recoverySlots.get(l);
  if (!slot) return null;
  if (slot.base !== null) return { version: slot.base.version };
  return slot.editorBase;
}

/** Records the file version currently displayed by the mounted normal editor (`ManualFileEditorInner`) owning `owner`. */
export function setEditorBase(l: Line, owner: symbol, base: { version: string | null }): void {
  const slot = recoverySlot(l);
  if (slot.editorOwner === owner && slot.editorBase !== null && slot.editorBase.version === base.version) return;
  slot.editorOwner = owner;
  slot.editorBase = base;
  notifyDisplayed(slot);
}

/** Clears the displayed base only if `owner` is still the active mounted editor on `l`. */
export function clearEditorBase(l: Line, owner: symbol): void {
  const slot = recoverySlots.get(l);
  if (slot?.editorOwner !== owner) return;
  slot.editorOwner = null;
  slot.editorBase = null;
  notifyDisplayed(slot);
}

/** Pins the unreadable file metadata once shown; ignores background reads while already pinned. */
export function pinRecoveryBase(l: Line, base: RecoveryBase): boolean {
  const slot = recoverySlot(l);
  if (slot.base !== null) return false;
  slot.base = base;
  notifyRecovery(slot);
  return true;
}

/** Explicitly updates or clears the pinned recovery base (reload, successful replace/import, or instance replacement). */
export function replaceRecoveryBase(l: Line, base: RecoveryBase | null): void {
  const slot = recoverySlot(l);
  slot.base = base;
  notifyRecovery(slot);
}

/** Subscribes to changes in this line's pinned recovery base (for `React.useSyncExternalStore`). */
export function subscribeRecoveryBase(l: Line, cb: () => void): () => void {
  const slot = recoverySlot(l);
  slot.listeners.add(cb);
  return () => {
    slot.listeners.delete(cb);
  };
}

/** Subscribes to changes in this line's displayed base (recovery screen or mounted normal editor). */
export function subscribeDisplayedBase(l: Line, cb: () => void): () => void {
  const slot = recoverySlot(l);
  slot.displayedListeners.add(cb);
  return () => {
    slot.displayedListeners.delete(cb);
  };
}

/**
 * A recovery replaced core's data (decision record 0240): core keeps a recovered file's own save time, which
 * can be older than saves the page knew, so the newest save it knew of is forgotten, and a new era
 * begins (reads sent before it are discarded as they land). Each open editor (normal or recovery)
 * reads the file and updates or preserves its draft; when no editor is mounted, any pinned recovery
 * base is dropped so the next open reads the recovered instance fresh (closed editors' cached files
 * are dropped in api/events.ts `resync`).
 */
export function replaced(l: Line, reread = false): void {
  l.era++;
  l.newest = null;
  if (l.replacements.size === 0) {
    const slot = recoverySlots.get(l);
    if (slot && slot.base !== null) {
      slot.base = null;
      notifyRecovery(slot);
    }
    return;
  }
  for (const f of [...l.replacements]) f(reread);
}
