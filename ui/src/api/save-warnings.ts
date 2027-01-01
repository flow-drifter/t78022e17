// What core warned about in the latest saves. Every write that answers an `Outcome` runs through
// `noteOutcome`, and the shell shows what is kept here (live/save-warnings.tsx), so no page has to
// show warnings itself, or can forget to.
import { session, type SessionMark } from "./session";
import type { EntityKind } from "./entities";
import type { Outcome, RefEntityKind, SaveResult } from "./types";

export interface SaveWarning {
  /** The entity it is about: `kind/id`, as Core's issues name it. */
  key: string;
  kind: RefEntityKind;
  name: string;
  messages: string[];
  /** Taken before the save was sent: the warning ends with that session (`session.isCurrent`). */
  mark: SessionMark;
}

let kept: readonly SaveWarning[] = [];
const listeners = new Set<() => void>();

function keep(next: readonly SaveWarning[]) {
  kept = next;
  for (const fn of listeners) fn();
}

export const saveWarnings = {
  get: (): readonly SaveWarning[] => kept,
  dismiss: (key: string) => keep(kept.filter((w) => w.key !== key)),
  subscribe: (fn: () => void): (() => void) => {
    listeners.add(fn);
    return () => {
      listeners.delete(fn);
    };
  },
};

const REF_KIND: Record<EntityKind | "edges", RefEntityKind> = {
  bundles: "bundle",
  edges: "edge",
  "feed-providers": "feed_provider",
  feeds: "feed",
  "forward-zones": "forward_zone",
  "lookup-providers": "lookup_provider",
  profiles: "profile",
  proxies: "proxy",
  "sqs-queues": "sqs_queue",
  "trust-stores": "trust_store",
  "upstream-groups": "upstream_group",
  upstreams: "upstream",
};

/** One write can save more than one entity: applied provider files also change bundles. */
function remember(kind: RefEntityKind, outcome: Outcome, mark: SessionMark) {
  const saved = `${kind}/${outcome.id}`;
  const entity = (outcome.entity ?? {}) as { name?: string | null; zone?: string };
  const about = new Map<string, SaveWarning>();
  for (const w of outcome.warnings) {
    const key = `${w.entity}/${w.id}`;
    const name = (key === saved && (entity.name || entity.zone)) || w.id;
    const one = about.get(key) ?? { key, kind: w.entity as RefEntityKind, name, messages: [], mark };
    const message = w.message.trim();
    if (!one.messages.includes(message)) one.messages.push(message);
    about.set(key, one);
  }
  const others = kept.filter((w) => w.key !== saved && !about.has(w.key) && session.isCurrent(w.mark));
  keep([...others, ...about.values()]);
}

/**
 * Runs a create, save or delete and keeps its warnings, in place of those of the entity's save
 * before. A write that fails changes nothing, so the earlier warnings stay. One that ends after its
 * session did keeps none: another user may be signed in by then.
 */
export async function noteOutcome<T extends Outcome | { outcome: Outcome }>(
  kind: EntityKind | "edges",
  write: () => Promise<T>,
): Promise<T> {
  const mark = session.mark();
  const answer = await write();
  if (session.isCurrent(mark)) remember(REF_KIND[kind], "outcome" in answer ? answer.outcome : answer, mark);
  return answer;
}

/** `noteOutcome` for a manual feed's file, saved or imported, whose answer has no entity. */
export async function noteFileSave<T extends Pick<SaveResult, "warnings">>(feed: string, write: () => Promise<T>): Promise<T> {
  const { result } = await noteOutcome("feeds", async () => {
    const result = await write();
    return { result, outcome: { id: feed, warnings: result.warnings } };
  });
  return result;
}
