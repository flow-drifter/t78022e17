// Core's presets for feeds: a provider with the files it selects, or a manual feed, and the bundle they go into.
import type { FeedDef, FeedProviderDef } from "../../../src/api/types";
import { found, Refusal, type Schemas } from "../../routes";
import { runCheck, startProvider } from "./checking";
import { store } from "./files";
import { addToBundle, feedsOf } from "./select";
import { fixedFile, PRESETS, type Preset } from "./sources";
import type { ListsState } from "./state";

const isInstalled = (s: ListsState, p: Preset) => {
  if (p.feed) return s.core.config.feeds.has(p.feed.id);
  const files = s.core.config["feed-providers"].get(p.provider?.id)?.files;
  return files !== undefined && (p.provider?.files ?? []).every((f) => files.some((x) => x.match === f.match));
};

export const presetViews = (s: ListsState): Schemas["PresetView"][] =>
  PRESETS.map((p) => {
    const waiting = s.providers.get(p.provider?.id ?? "")?.waiting;
    return { ...p, installed: isInstalled(s, p), ...(waiting && waiting.bundle === p.bundle ? { pending: waiting } : {}) };
  });

/** A manual preset: a feed with its file. */
function installFeed(s: ListsState, p: Preset, feed: Partial<FeedDef> & { id: string }): Schemas["Installed"] {
  const created = !s.core.config.feeds.has(feed.id);
  if (created) s.core.config.feeds.save({ enabled: true, ...feed });
  const restored = s.feed(feed.id).file === undefined;
  if (restored) store(s, feed.id, p.file ?? "");
  const added = p.bundle !== undefined && addToBundle(s, p.bundle, [feed.id]);
  if (created || added) s.core.rollout.publish(added && p.bundle ? [p.bundle] : []);
  return { provider: null, feeds: [feed.id], created, file_restored: restored, bundle_added: added };
}

function refuseOtherSource(now: FeedProviderDef, wanted: NonNullable<Preset["provider"]>) {
  if (now.module === wanted.module) return;
  throw new Refusal(409, "conflict", `a feed provider "${wanted.id}" exists with another module ("${now.module}", not this preset's "${wanted.module}"): delete it first to install the preset, or keep it`);
}

function installProvider(s: ListsState, p: Preset, wanted: NonNullable<Preset["provider"]>): Schemas["Installed"] {
  const providers = s.core.config["feed-providers"];
  const now = providers.get(wanted.id);
  const patterns = wanted.files.map((f) => f.match);
  if (now) {
    refuseOtherSource(now, wanted);
    const missing = wanted.files.filter((f) => !now.files?.some((x) => x.match === f.match));
    const { files = [], exclude = [] } = now;
    s.edit("feed-providers", wanted.id, { files: [...files, ...missing], exclude: exclude.filter((x) => !patterns.includes(x)) });
  } else {
    providers.save({ id: wanted.id, name: wanted.name, module: wanted.module, preset: { id: p.id }, files: wanted.files, exclude: [], enabled: true });
  }
  const state = startProvider(s, wanted.id);
  const bundle = p.bundle ?? "";
  state.waiting = { bundle, files: patterns, state: s.core.config.bundles.has(bundle) ? "waiting" : "bundle_missing" };
  const held = (ids: string[]) => ids.some((id) => s.bundlesOf(id).some((b) => b.id === bundle));
  // A source that was listed before, or that is one file, gives its feeds at once. Another is asked first.
  const before = held(feedsOf(s, wanted.id).filter((f) => patterns.includes(f.file ?? "")).map((f) => f.id ?? ""));
  runCheck(s, wanted.id, now ? "edit" : "first", now || fixedFile(wanted.module) ? 0 : undefined);
  const feeds = feedsOf(s, wanted.id).filter((f) => patterns.includes(f.file ?? "")).map((f) => f.id ?? "");
  const left = s.providers.get(wanted.id)?.waiting;
  return { provider: wanted.id, feeds, created: now === undefined, file_restored: false, bundle_added: !before && held(feeds), ...(left ? { pending: left } : {}) };
}

export function installPreset(s: ListsState, id: string): Schemas["Installed"] {
  const p = found(PRESETS.find((x) => x.id === id), "feed preset");
  if (p.feed) return installFeed(s, p, p.feed);
  return installProvider(s, p, found(p.provider, "feed preset"));
}
