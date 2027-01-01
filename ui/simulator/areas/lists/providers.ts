// The routes of feed providers: their files, checks and discoveries.
import type { FeedDef, FeedProviderDef } from "../../../src/api/types";
import type { Core } from "../../core";
import { entityRoutes } from "../../entities";
import { pageOf } from "../../paging";
import { secretsIn } from "../../references";
import { found, invalid, Refusal, type Routes, type Schemas } from "../../routes";
import { DAY, iso, rangeOf, rangeUsed } from "../../time";
import { queueStatus } from "../system/connections";
import { checkNow, runCheck, select, startProvider } from "./checking";
import { checksOf, checkView, nextCheck } from "./checks";
import { dropFeed } from "./feeds";
import { literal } from "./glob";
import { installPreset, presetViews } from "./presets";
import { acceptedSubdomains } from "./review";
import { addToBundle, excludedBy, feedsOf, isSelected, providerOf, providerState, skippedCounts, skippedOf, waitingFeeds } from "./select";
import { fixedFile, modules, sourceVersion } from "./sources";
import { stateOf, type ListedFile, type ListsState } from "./state";

const MOST_PROBED = 50;
const LIMIT = 500;

/** The place of the files: they are read from there, so a change of it is another source. */
const source = (p: FeedProviderDef | undefined) => JSON.stringify([p?.module, p?.config]);

function checkProvider(core: Core, next: FeedProviderDef, before: FeedProviderDef | undefined): FeedProviderDef {
  const s = stateOf(core);
  const id = next.id ?? "";
  const refuse = (field: string, code: string, message: string) => invalid("feed_provider", id, field, message, code);
  const module = modules(s).find((m) => m.id === next.module);
  if (!module) throw refuse("module", "no_such_module", `there is no download module "${next.module}"`);
  if (!before && module.waiting) throw refuse("module", "module_waiting", module.waiting);
  const config = core.config["feed-providers"].draft({ ...next }).effective as FeedProviderDef;
  const values = (config.config ?? {}) as Record<string, unknown>;
  for (const key of (module.config_schema as { required?: string[] }).required ?? []) {
    if (values[key] === undefined || values[key] === "") throw refuse(`config.${key}`, "required", `${key} is required`);
  }
  const unknown = secretsIn(next.config).find((name) => !core.areas.system.hasSecret(name));
  if (unknown !== undefined) throw refuse("config", "unknown_secret", `secret "${unknown}" doesn't exist`);
  if ((next.files ?? []).some((f) => !f.match.trim())) throw refuse("files", "bad_pattern", "a pattern can't be empty");
  if (next.trigger?.kind === "sqs" && !core.config["sqs-queues"].has(next.trigger.queue)) throw refuse("trigger.queue", "unknown_sqs_queue", "the SQS queue doesn't exist");
  return next;
}

function savedProvider(core: Core, next: FeedProviderDef, before: FeedProviderDef | undefined): undefined {
  const s = stateOf(core);
  const id = next.id ?? "";
  const state = startProvider(s, id);
  const moved = before !== undefined && source(next) !== source(before);
  if (moved) {
    state.source += 1;
    state.files = [];
    state.probes.clear();
    delete state.failing;
  }
  if (next.enabled === false || s.waitsFor(next.module) !== null) return;
  const selects = (p: FeedProviderDef | undefined) => JSON.stringify([p?.files, p?.exclude, p?.enabled]);
  // A module with one file gives its feed with the save. Other sources are listed first.
  if (fixedFile(next.module)) runCheck(s, id, before ? "edit" : "first", 0);
  else if (!before || moved || selects(before) !== selects(next)) runCheck(s, id, before ? "edit" : "first");
}

const entity = entityRoutes("feed-providers", {
  check: checkProvider,
  saved: savedProvider,
  outcome: (core, next) => ({ feeds_added: fixedFile(next.module) ? feedsOf(stateOf(core), next.id ?? "").map((f) => f.id ?? "") : [] }),
  deleting: (core, gone) => {
    const feeds = feedsOf(stateOf(core), gone.id ?? "").map((f) => f.name);
    if (feeds.length > 0) throw new Refusal(409, "conflict", `feed provider "${gone.name}" still has feeds (${feeds.join(", ")}); delete them first (Export keeps a feed's entries and dates)`);
  },
  deleted: (core, gone) => {
    stateOf(core).providers.delete(gone.id ?? "");
    return undefined;
  },
});

/** How the checks of the last day went. */
function checkTimes(s: ListsState, id: string) {
  const checks = checksOf(s, id);
  const now = s.core.now();
  const day = checks.filter((c) => c.at >= now - DAY);
  const ok = checks.find((c) => c.ok);
  const failures = ok ? checks.indexOf(ok) : checks.length;
  const at = (c: { at: number } | undefined) => (c ? iso(c.at) : null);
  return {
    checks_24h: day.length, failures_24h: day.filter((c) => !c.ok).length, last_check: at(checks[0]), last_ok: at(ok), failing_since: at(checks[failures - 1]),
    nudged_at: at(checks.find((c) => c.cause === "sqs")),
  };
}

/** What a provider that waits for messages reads of its queue. */
function subscription(s: ListsState, p: FeedProviderDef, nudged: string | null): Schemas["SqsSubscription"] | null {
  const queue = p.trigger?.kind === "sqs" ? s.core.config["sqs-queues"].get(p.trigger.queue) : undefined;
  return queue ? { queue: queue.id, queue_status: queueStatus(s.core, queue), last_nudge_at: nudged, last_nudge_message: nudged ? '{"list":"threats","revision":184}' : null } : null;
}

function providerStatus(s: ListsState, p: FeedProviderDef): Schemas["ProviderStatus"] {
  const id = p.id ?? "";
  const state = startProvider(s, id);
  const times = checkTimes(s, id);
  const lists = fixedFile(p.module) === null;
  const trigger = p.trigger?.kind ?? "dynamic";
  const paused = (state.pausedUntil ?? 0) > s.core.now() ? state.pausedUntil : undefined;
  return {
    provider: id, name: p.name ?? id, module: p.module ?? "", enabled: p.enabled !== false, trigger, ...times, checking: state.checking, next_check: nextCheck(s, id),
    feeds: feedsOf(s, id).map((f) => f.id ?? ""), pending_review: waitingFeeds(s, id).length, skipped: skippedCounts(s, p), k: trigger === "dynamic" ? 2 : null, k_choice: null,
    lists_files: lists, listing: lists && state.files.length > 0 ? { files: state.files.length, whole: state.whole } : null, listing_incomplete: state.incomplete === true,
    source_version: sourceVersion(id, state.source), paused_until: paused === undefined ? null : iso(paused), backup: state.backup ?? null, waiting: s.waitsFor(p.module),
    sqs: subscription(s, p, times.nudged_at),
  };
}

function refuseOtherSource(s: ListsState, id: string, version: string | null | undefined) {
  if (version && version !== sourceVersion(id, providerState(s, id).source)) {
    throw new Refusal(409, "source_changed", "the provider's source changed since its files were read; refresh them and try again");
  }
}

// Files

function fileRow(s: ListsState, p: FeedProviderDef, { file }: ListedFile, of: { feeds: Map<string, FeedDef>; skipped: Map<string, string> }): Schemas["ProviderFile"] {
  const excluded = excludedBy(p, file);
  const probe = s.providers.get(p.id ?? "")?.probes.get(file);
  const feed = of.feeds.get(file);
  return {
    file, selected: isSelected(p, file), excluded: excluded.length > 0, excluded_by: excluded, feed: feed?.id ?? null, no_feed: of.skipped.get(file) ?? null,
    confirmed_format: feed?.format ?? null, detected_format: probe?.detected_format ?? null, detect_outcome: probe?.outcome ?? null, detect_error: probe?.error ?? null,
    detect_candidates: probe?.candidates ?? [], previews: probe?.previews ?? [],
  };
}

/** The folders and files directly in a folder; `undefined` for a search, which has files only. */
function folder(files: readonly ListedFile[], prefix: string | undefined, hasFeed: (file: string) => boolean) {
  const folders = new Map<string, Schemas["FilePrefix"]>();
  const own: ListedFile[] = [];
  for (const f of files) {
    const slash = prefix === undefined ? -1 : f.file.indexOf("/", prefix.length);
    if (slash < 0) {
      own.push(f);
      continue;
    }
    const key = f.file.slice(0, slash + 1);
    const known = folders.get(key) ?? { prefix: key, files: 0, feeds: 0 };
    folders.set(key, { prefix: key, files: known.files + 1, feeds: known.feeds + Number(hasFeed(f.file)) });
  }
  return { folders, own };
}

/** Whether a file is of a status that the listing can be narrowed to. */
const STATUSES = new Map<string, (row: Schemas["ProviderFile"], waiting: ReadonlySet<string>) => boolean>([
  ["feed", (row) => Boolean(row.feed)],
  ["available", (row) => !row.feed && !row.excluded && !row.no_feed],
  ["excluded", (row) => row.excluded],
  ["pending_review", (row, waiting) => waiting.has(row.feed ?? "")],
  ["skipped", (row) => Boolean(row.no_feed)],
]);

/** A folder's folders and files, or the files of a search or a status. Folders come first, and a page holds both. */
function listing(s: ListsState, id: string, q: { status?: string; q?: string; prefix?: string; delimiter?: string; cursor?: string; limit?: string }): Schemas["ListingPage"] {
  const p = providerOf(s, id);
  const state = providerState(s, id);
  if (q.delimiter !== undefined && q.delimiter !== "/") throw new Refusal(400, "bad_request", "delimiter: only /");
  const hasStatus = STATUSES.get(q.status ?? "");
  if (q.status !== undefined && !hasStatus) throw new Refusal(400, "bad_request", `status: no ${q.status}`);
  const files = [...state.files].sort((a, b) => (a.file < b.file ? -1 : 1));
  const of = { feeds: new Map(feedsOf(s, id).map((f) => [f.file ?? "", f])), skipped: new Map(skippedOf(s, p).map((f) => [f.file, f.reason])) };
  const needle = q.q?.trim().toLowerCase() ?? "";
  const prefix = needle ? "" : (q.prefix ?? "");
  const waiting = new Set(waitingFeeds(s, id).map((f) => f.id ?? ""));
  const within = files.filter((f) => f.file.startsWith(prefix) && f.file.toLowerCase().includes(needle));
  const { folders, own } = folder(within, needle || hasStatus || q.delimiter === undefined ? undefined : prefix, (file) => of.feeds.has(file));
  const shown = hasStatus ? own.filter((f) => hasStatus(fileRow(s, p, f, of), waiting)) : own;
  const keys = new Set([...folders.keys(), ...shown.map((f) => f.file)]);
  const page = pageOf([...folders.keys(), ...own.map((f) => f.file)], q, (key) => key, 100, 1000, (key) => keys.has(key));
  return {
    prefixes: page.items.flatMap((key) => folders.get(key) ?? []),
    items: own.filter((f) => page.items.includes(f.file)).map((f) => fileRow(s, p, f, of)),
    next_cursor: page.next_cursor, total: keys.size, source_version: sourceVersion(id, state.source),
    listing: state.files.length > 0 ? { files: state.files.length, whole: state.whole } : null,
  };
}

/** What a probe of a file finds: the format, and what each one that fits makes of it. */
function probe(s: ListsState, id: string, file: string): Schemas["FileFormatProbe"] {
  const listed = providerState(s, id).files.find((f) => f.file === file);
  const plain = { file, addresses_only: false, candidates: [], detected_format: null, error: null, previews: [] };
  if (!listed) return { ...plain, outcome: "error", error: "the source has no such file" };
  if (listed.holds === "error") return { ...plain, outcome: "error", error: "HTTP 403 from the source" };
  if (listed.holds === null) return { ...plain, outcome: "unrecognized" };
  const candidates: Schemas["FeedFormat"][] = listed.holds === "ambiguous" ? ["plain", "adblock"] : [listed.holds];
  const rules = 300 + file.length * 37;
  const preview = (format: Schemas["FeedFormat"]): Schemas["FormatPreview"] => ({
    format, format_options: { strict_hostnames: false },
    parse: { lines: rules + 14, rule_lines: rules, kept: rules - 2, errors: 2, entries: { dns: rules - 2, ip: 0, browser: 0 }, warnings: {}, error_samples: [{ line_no: 41, reason: "Unreadable", text: "example..org" }, { line_no: 212, reason: "Unreadable", text: "-example.net" }] },
  });
  return { ...plain, outcome: listed.holds === "ambiguous" ? "ambiguous" : "detected", detected_format: listed.holds === "ambiguous" ? null : listed.holds, candidates, previews: candidates.map(preview) };
}

function probeFiles(s: ListsState, id: string, { files, source_version }: Schemas["ProbeFilesRequest"]): Schemas["FileFormatProbe"][] {
  providerOf(s, id);
  refuseOtherSource(s, id, source_version);
  if (files.length > MOST_PROBED) throw new Refusal(400, "bad_request", "at most 50 files per probe request");
  const state = providerState(s, id);
  return files.map((file) => {
    const found = probe(s, id, file);
    state.probes.set(file, found);
    return found;
  });
}

type Apply = Schemas["ApplyFilesRequest"];

/** What a set of changes to a provider's files makes of the provider. */
function filesAfter(s: ListsState, p: FeedProviderDef, body: Apply): Pick<FeedProviderDef, "files" | "exclude"> {
  const add = body.add ?? [];
  let files = [...(p.files ?? [])];
  const names = add.map((a) => a.file);
  let exclude = (p.exclude ?? []).filter((x) => !(body.unignore ?? []).includes(x) && !names.some((n) => literal(n) === x));
  exclude = [...new Set([...exclude, ...(body.ignore ?? []).map(literal)])];
  if (body.inclusion_pattern != null) {
    const glob = files.find((f) => f.match.includes("*"));
    files = files.filter((f) => !f.match.includes("*"));
    if (body.inclusion_pattern) files.push({ ...glob, match: body.inclusion_pattern });
  }
  for (const { file, format, feed } of add) {
    const holds = s.providers.get(p.id ?? "")?.files.find((f) => f.file === file)?.holds;
    const known = holds === "ambiguous" || holds === "error" || holds === null ? undefined : holds;
    const own = { match: literal(file), feed: { ...(feed as Partial<FeedDef> | undefined), format: format ?? (feed as Partial<FeedDef> | undefined)?.format ?? known } };
    // A file's own entry goes before a pattern that selects it too.
    files = [own, ...files.filter((f) => f.match !== own.match)];
  }
  return { files, exclude };
}

/** Refuses files that the source doesn't have, whose format nobody knows, or that go into a bundle that can't take them. */
function refuseWrongFiles(s: ListsState, id: string, add: readonly Schemas["ApplyFileAdd"][]) {
  const refuse = (field: string, code: string, message: string) => invalid("feed_provider", id, field, message, code);
  const { files } = providerState(s, id);
  for (const [i, { file, format, feed }] of add.entries()) {
    const listed = files.find((f) => f.file === file);
    if (!listed) throw refuse(`add[${i}]`, "file_not_listed", `the source has no file "${file}"`);
    const unknown = listed.holds === null || listed.holds === "ambiguous" || listed.holds === "error";
    if (unknown && !format && !(feed as Partial<FeedDef> | undefined)?.format) throw refuse(`add[${i}]`, "format_required", `choose a format for "${file}"`);
  }
  for (const b of new Set(add.flatMap((a) => a.bundles ?? []))) {
    const bundle = s.core.config.bundles.get(b);
    if (!bundle) throw refuse("add", "unknown_bundle", `no bundle "${b}"`);
    if (bundle.trial_profile) throw refuse("add", "trial_bundle_single_feed", `cannot attach feeds to single-feed trial bundle "${b}"`);
  }
}

function applyFiles(s: ListsState, id: string, body: Apply): Schemas["ApplyFilesResult"] {
  const p = providerOf(s, id);
  refuseOtherSource(s, id, body.source_version);
  const { add = [], remove = [], ignore = [], unignore = [] } = body;
  refuseWrongFiles(s, id, add);
  const changed = new Set(remove.map((feed) => found(s.def(feed), "feed")).flatMap((f) => dropFeed(s, f)));
  const saved = s.edit("feed-providers", id, filesAfter(s, providerOf(s, id), body));
  const added = select(s, id);
  const feeds = new Map(feedsOf(s, id).map((f) => [f.file, f.id]));
  for (const { file, bundles = [] } of add) {
    const feed = feeds.get(file);
    bundles.filter((b) => feed && addToBundle(s, b, [feed])).forEach((b) => changed.add(b));
  }
  return {
    added, removed: remove, ignored: ignore, unignored: unignore, bundles_updated: [...changed],
    outcome: { id, entity: { ...p, ...saved }, warnings: [], feeds_added: added, effects: s.core.rollout.publish([...changed]) },
  };
}

// Discoveries

function discoveries(s: ListsState, id: string): Schemas["Discoveries"] {
  const p = providerOf(s, id);
  const alerts = s.core.areas.alerts.all();
  return {
    pending: waitingFeeds(s, id).map((f) => {
      const state = s.feed(f.id ?? "");
      return {
        feed: f.id ?? "", name: f.name ?? "", file: f.file ?? null, reopened: state.reopened === true, discovered_at: state.foundAt ? iso(state.foundAt) : null,
        alert: alerts.find((a) => a.dedupe_key === `feed_added:${f.id}` && a.state === "open")?.id ?? null,
      };
    }),
    reviewed: feedsOf(s, id).filter((f) => s.feed(f.id ?? "").kept).length,
    skipped: skippedCounts(s, p),
  };
}

/** Does what was decided on one feed. Returns the bundles to build again. */
function reviewOne(s: ListsState, provider: string, feed: string, { action, accept_subdomains }: Schemas["ReviewBody"]): string[] {
  const def = s.def(feed);
  if (def?.provider !== provider) throw new Refusal(404, "not_found", `the provider has no feed "${feed}"`);
  const { config } = s.core;
  if (action === "delete") return dropFeed(s, def);
  if (action === "disable") s.edit("feeds", feed, { enabled: false });
  else if (action === "keep") s.feed(feed).kept = true;
  else {
    const bundle = found(config.bundles.get(action.add_to_bundle), "bundle");
    acceptedSubdomains(s, { bundle: { ...bundle, feeds: [...(bundle.feeds ?? []), { feed }] } }, accept_subdomains?.[feed]);
    addToBundle(s, action.add_to_bundle, [feed]);
    return [action.add_to_bundle];
  }
  return [];
}

function review(s: ListsState, id: string, body: Schemas["ReviewBody"]): Schemas["Reviewed"] {
  providerOf(s, id);
  refuseOtherSource(s, id, body.source_version);
  const bundles = new Set<string>();
  const results = body.feeds.map((feed): Schemas["ReviewResult"] => {
    try {
      reviewOne(s, id, feed, body).forEach((b) => bundles.add(b));
      return { feed, ok: true };
    } catch (error) {
      if (!(error instanceof Refusal)) throw error;
      return { feed, ok: false, code: error.code, message: error.message, details: error.more.details ?? null };
    }
  });
  s.core.rollout.publish([...bundles]);
  return { results };
}

function skipped(s: ListsState, id: string, q: { cursor?: string; limit?: string }): Schemas["SkippedPage"] {
  const p = providerOf(s, id);
  const rows = skippedOf(s, p).map(({ file, reason }) => ({ file, reason }));
  return { ...pageOf(rows, q, (r) => r.file, 100, LIMIT), counts: skippedCounts(s, p) };
}

function checks(s: ListsState, id: string, q: { from?: string; to?: string; cursor?: string; limit?: string }, now: number) {
  providerOf(s, id);
  const range = q.from ? rangeOf(q, now, s.core.startedAt - 60 * DAY) : undefined;
  const rows = checksOf(s, id).filter((c) => !range || (c.at >= range.from && c.at < range.to)).map(checkView);
  return { ...pageOf(rows, q, (c) => c.id), range: range ? rangeUsed(range) : null };
}

export const providerRoutes = {
  ...entity,
  "GET /feed-providers/{id}/resolved": (core, { path }) => found(core.config["feed-providers"].view(path.id), "feed provider"),
  "GET /feed-provider-status": (core, { query }) => {
    const page = pageOf(core.config["feed-providers"].list(), query, (p) => p.id ?? "");
    return { ...page, items: page.items.map((p) => providerStatus(stateOf(core), p)) };
  },
  "GET /feed-providers/{id}/status": (core, { path }) => providerStatus(stateOf(core), providerOf(stateOf(core), path.id)),
  "GET /feed-providers/{id}/checks": (core, { path, query, now }) => checks(stateOf(core), path.id, query, now),
  "GET /feed-providers/{id}/listing": (core, { path, query }) => listing(stateOf(core), path.id, query),
  "GET /feed-providers/{id}/skipped": (core, { path, query }) => skipped(stateOf(core), path.id, query),
  "GET /feed-providers/{id}/discoveries": (core, { path }) => discoveries(stateOf(core), path.id),
  "POST /feed-providers/{id}/discoveries/review": (core, { path, body }) => review(stateOf(core), path.id, body),
  "POST /feed-providers/{id}/files/probe": (core, { path, body }) => probeFiles(stateOf(core), path.id, body),
  "POST /feed-providers/{id}/files/apply": (core, { path, body }) => applyFiles(stateOf(core), path.id, body),
  "POST /feed-providers/{id}/check": (core, { path }) => checkNow(stateOf(core), path.id),
  "GET /download-modules": (core) => modules(stateOf(core)),
  "POST /download-modules/{module}/resolve": (core, { path, body }) => {
    found(modules(stateOf(core)).find((m) => m.id === path.module), "download module");
    return core.config["feed-providers"].draft({ ...body, module: path.module });
  },
  "GET /feed-presets": (core) => presetViews(stateOf(core)),
  "POST /feed-presets/{id}": (core, { path }) => installPreset(stateOf(core), path.id),
} satisfies Partial<Routes>;
