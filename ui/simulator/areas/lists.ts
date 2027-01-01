// Feeds, feed providers, bundles, and what they say of a name.
import type { Core } from "../core";
import type { Routes, Schemas } from "../routes";
import type { Listed } from "../world";
import { listAlerts, type ListAlert } from "./lists/alerts";
import { bundleRoutes, built } from "./lists/bundles";
import { feedRoutes } from "./lists/feeds";
import { appendLines } from "./lists/files";
import { decide, listedIn } from "./lists/match";
import { providerRoutes } from "./lists/providers";
import { basicLists, newLists } from "./lists/sample";
import { fullLists } from "./lists/sample-full";
import { waitingFeeds } from "./lists/select";
import { ListsState } from "./lists/state";
import { pendingOf } from "./lists/status";

export interface ListsArea {
  /** What the bundles of a profile decide for a name: the rule that wins, if one matches. */
  decide: (profile: string | null, name: string) => Listed | undefined;
  /** The rule of one bundle that decides a name, such as of a bundle on trial. */
  listedIn: (bundle: string, name: string) => Listed | undefined;
  /** A build of the bundle ended: its new version. Called by the rollout. */
  built: (bundle: string) => { head: string; stats: Record<string, unknown> };
  /** Adds a line to a manual list, as "Allow permanently" and "Block this name" do. */
  addLine: (feed: string, line: string) => void;
  /** The update of a feed that waits for a decision, or that was refused. */
  pending: (feed: string) => Schemas["PendingUpdate"] | null;
  /** The new feeds that wait for a review, with their providers. */
  discovered: () => { provider: string; feed: string; foundAt: number }[];
  /** What the safety checks and the builds say now, as alerts that hold until their cause is gone. */
  alerts: () => ListAlert[];
  /** The runs, files, builds and checks that the routes read. */
  state: ListsState;
}

export function createLists(core: Core): ListsArea {
  const state = new ListsState(core);
  const since = core.startedAt - core.areas.system.installedMs();
  if (core.sample === "new") newLists(state, since);
  else basicLists(state, since);
  if (core.sample === "full") fullLists(state);
  return {
    state,
    decide: (profile, name) => decide(state, profile, name),
    listedIn: (id, name) => {
      const bundle = core.config.bundles.get(id);
      return bundle && listedIn(state, bundle, name);
    },
    built: (bundle) => built(state, bundle),
    addLine(feed, line) {
      appendLines(state, feed, [line]);
    },
    pending: (feed) => {
      const def = state.def(feed);
      return def ? pendingOf(state, def, state.feed(feed)) : null;
    },
    discovered: () => core.config["feed-providers"].ids().flatMap((provider) =>
      waitingFeeds(state, provider).map((f) => ({ provider, feed: f.id ?? "", foundAt: state.feed(f.id ?? "").foundAt ?? core.startedAt }))),
    alerts: () => listAlerts(state),
  };
}

export const listsRoutes = { ...feedRoutes, ...providerRoutes, ...bundleRoutes } satisfies Partial<Routes>;
