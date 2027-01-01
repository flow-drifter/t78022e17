// A check of a provider: it lists the source, makes the feeds of new files, and puts a preset's feeds into its bundle.
import { Refusal, type Schemas } from "../../routes";
import { iso, MINUTE } from "../../time";
import { checksOf } from "./checks";
import { addFeeds, addToBundle, feedsOf, providerOf, providerState } from "./select";
import { listingOf } from "./sources";
import type { ListsState, ProviderState } from "./state";

const CHECK_MS = 1_800;
/** Two checks are this far apart at least. */
const APART = 2 * MINUTE;

/** The state of a provider, made with its first save. */
export function startProvider(s: ListsState, id: string): ProviderState {
  const known = s.providers.get(id);
  if (known) return known;
  const now = s.core.now();
  const made: ProviderState = { files: [], whole: true, source: 1, since: now, extra: [], checking: false, outages: [], probes: new Map() };
  s.providers.set(id, made);
  return made;
}

/** The feeds of a preset's files go into its bundle as soon as they are there. */
function completePreset(s: ListsState, id: string): string[] {
  const state = providerState(s, id);
  const { waiting } = state;
  if (waiting?.state !== "waiting") return [];
  const feeds = feedsOf(s, id).filter((f) => waiting.files.includes(f.file ?? ""));
  const added = addToBundle(s, waiting.bundle, feeds.map((f) => f.id ?? ""));
  const files = waiting.files.filter((file) => !feeds.some((f) => f.file === file));
  if (files.length > 0) state.waiting = { ...waiting, files };
  else delete state.waiting;
  return added ? [waiting.bundle] : [];
}

/** Reads the source again and makes what its files give. Returns the new feeds. */
export function select(s: ListsState, id: string): string[] {
  const p = providerOf(s, id);
  const state = providerState(s, id);
  state.files = state.files.length > 0 ? state.files : listingOf(p);
  const added = addFeeds(s, p, s.core.now());
  const bundles = completePreset(s, id);
  if (added.length + bundles.length > 0) s.core.rollout.publish(bundles);
  return added;
}

/** Checks a provider now. Its answer takes `ms`, and is there at once with 0. */
export function runCheck(s: ListsState, id: string, cause: string, ms = CHECK_MS) {
  const state = startProvider(s, id);
  state.checking = ms > 0;
  const end = () => {
    if (!s.core.config["feed-providers"].has(id)) return;
    state.checking = false;
    const { failing } = state;
    state.extra.unshift({ at: s.core.now(), cause, ok: !failing, error: failing?.error ?? null });
    if (!failing) select(s, id);
    s.tell(id);
  };
  if (ms > 0) s.core.after(ms, end);
  else end();
}

export function checkNow(s: ListsState, id: string): Schemas["CheckNow"] {
  const p = providerOf(s, id);
  const state = providerState(s, id);
  if (p.enabled === false) throw new Refusal(409, "conflict", "the feed provider is disabled");
  const waits = s.waitsFor(p.module);
  if (waits !== null) throw new Refusal(409, "module_waiting", waits);
  if (state.checking) return { result: "queued", at: null };
  const now = s.core.now();
  const earliest = Math.max((checksOf(s, id)[0]?.at ?? 0) + APART, state.pausedUntil ?? 0);
  if (earliest > now) {
    s.core.after(earliest - now, () => runCheck(s, id, "check_now"));
    return { result: "scheduled", at: iso(earliest) };
  }
  runCheck(s, id, "check_now");
  return { result: "started", at: null };
}
