// What the feed provider pages read and work out (providers.md §2, feeds.md §1,
// feed-scheduling.md): a provider's state in words, which of its feeds wait for a review, the
// files it could not make feeds of, and the one provider save that deletes several feeds.
import { ApiError } from "@/api/errors";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import type { Tone } from "@/components/patterns/status";
import { client, unwrap } from "@/api/http";
import { qk } from "@/api/queries";
import type { Alert, BundleDef, ChartLine, FeedDef, FeedProviderDef, ModuleInfo, PresetPending, ProviderStatus, ResolvedView } from "@/api/types";
import { queryRange } from "@/lib/openapi";
import { defaultValue, type SchemaRoot } from "@/lib/schema";
import { escapeControl } from "@/lib/text";

export const providerFollowKey = (id: string) => `feed-provider:${id}`;

export function useProviderStatus(id: string, refetchInterval?: (data: ProviderStatus | undefined, updatedAt: number) => number | false) {
  return useQuery({
    queryKey: qk.provider(id, "status"),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feed-providers/{id}/status", { params: { path: { id } }, signal })),
    refetchInterval: refetchInterval ? (q) => refetchInterval(q.state.data, q.state.dataUpdatedAt) : undefined,
  });
}

export type ProviderState = "off" | "failing" | "incomplete" | "paused" | "checking" | "ok";

/** The one thing to say about a provider now; null while its status is not known. */
export function providerState(p: Pick<FeedProviderDef, "enabled">, st: ProviderStatus | undefined): ProviderState | null {
  if (p.enabled === false) return "off";
  if (!st) return null;
  if (st.failing_since) return "failing";
  if (st.listing_incomplete) return "incomplete";
  if (st.paused_until) return "paused";
  if (st.checking) return "checking";
  return "ok";
}

export const PROVIDER_STATE: Record<ProviderState, { label: string; tone: Tone }> = {
  off: { label: "Off", tone: "neutral" },
  failing: { label: "Checks failing", tone: "critical" },
  incomplete: { label: "Listing incomplete", tone: "attention" },
  paused: { label: "Paused by a rate limit", tone: "info" },
  checking: { label: "Checking now", tone: "info" },
  ok: { label: "Checks working", tone: "ok" },
};

/** When a provider is checked, in words (feed-scheduling.md). */
export const TRIGGER: Record<string, { label: string; help: string }> = {
  dynamic: { label: "When a change is likely", help: "Picket learns from every check when each feed usually changes, and checks shortly after those times." },
  cron: { label: "On a schedule", help: "At the times a cron expression gives, in UTC." },
  sqs: { label: "When a queue message arrives", help: "On each message of an AWS SQS queue, and at least as often as the backstop says." },
};
export const triggerLabel = (kind: string | null | undefined) => TRIGGER[kind ?? "dynamic"]?.label ?? String(kind);

/** What caused a check, in words (ProviderCheckView.cause). */
export const CHECK_CAUSE: Record<string, string> = {
  trigger: "Scheduled",
  sqs: "Queue message",
  backstop: "Backstop",
  check_now: "Check now",
  first: "First check",
  edit: "After an edit",
};

/**
 * The module's facts the pages lay themselves out by. Until the modules are read, and when they
 * cannot be, nothing is hidden: a page must not drop its Files tab because a read is still on its way.
 */
export function moduleFacts(p: Pick<FeedProviderDef, "module" | "config">, modules: ModuleInfo[] | undefined, hasListing = false) {
  const info = modules?.find((m) => m.id === p.module);
  const mode = (p.config as { archive?: string } | undefined)?.archive ?? "auto";
  const archiveFiles = p.module === "http" && (mode === "tar" || (mode !== "none" && hasListing));
  return {
    info,
    /** The module lists files, so there are files to browse and globs to select them with. */
    listsFiles: archiveFiles || (modules ? info?.lists_files !== false : true),
    /** The modules are read, so the two facts are core's and not a default. */
    known: !!modules,
    /** Its providers have exactly one file, read by one feed. */
    oneFile: !archiveFiles && !!info?.fixed_file,
  };
}

export const providerUrl = (p: Pick<FeedProviderDef, "config">) => (typeof (p.config as { url?: unknown } | undefined)?.url === "string" ? (p.config as { url: string }).url : null);

// ---------------------------------------------------------------------------------------------
// Review (feeds.md §1): a new feed is on and in no bundle. Core resolves its `feed_added` alert
// once it joins a bundle, is turned off or is deleted, so what waits is read from the
// configuration itself, which cannot be dismissed or paged away; the alert only dates it.

/** The provider's feeds that wait for a decision: on, and in no bundle. */
export function pendingReview(provider: string, feeds: FeedDef[], bundles: BundleDef[]): FeedDef[] {
  const used = new Set(bundles.flatMap((b) => (b.feeds ?? []).map((f) => f.feed)));
  return feeds.filter((f) => f.provider === provider && f.enabled !== false && !used.has(f.id ?? ""));
}

/** Every provider's count of feeds waiting, for the collection and the sidebar. */
export function pendingByProvider(feeds: FeedDef[], bundles: BundleDef[]): Map<string, number> {
  const used = new Set(bundles.flatMap((b) => (b.feeds ?? []).map((f) => f.feed)));
  const out = new Map<string, number>();
  for (const f of feeds) if (f.provider && f.enabled !== false && !used.has(f.id ?? "")) out.set(f.provider, (out.get(f.provider) ?? 0) + 1);
  return out;
}

export interface Skipped {
  /** Why no feed was made. `cap`: the provider has as many feeds as one provider may. `limit`: the installation has as many feeds as it may. */
  reason: "cap" | "limit";
  /** How many files were skipped in all. */
  count: number;
  /** The first of them: core keeps 100 (cap) or 20 (limit) names with the alert. */
  files: string[];
  /** `limit`: the installation's limit and the feeds in use, when core said them. */
  limit?: number;
  inUse?: number;
  since: string;
}

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/**
 * The files a provider selected that got no feed, from the two open alerts that say so
 * (feeds/select.rs `announce`, `capacity_alerts`). Core keeps only a sample of the names with
 * each alert, so the list is "the first N of M" until core lists them (API need A-41).
 */
export function skippedFiles(alerts: Alert[] | undefined, provider: string): Skipped[] {
  const out: Skipped[] = [];
  for (const a of alerts ?? []) {
    if (a.state !== "open" || a.feed_provider !== provider) continue;
    const d = (a.details ?? {}) as Record<string, unknown>;
    if (a.kind === "feed_added" && !a.feed && Array.isArray(d.skipped)) {
      const files = strings(d.skipped);
      out.push({ reason: "cap", count: typeof d.count === "number" ? d.count : files.length, files, since: a.first_seen });
    } else if (a.kind === "feed_limit_reached") {
      const files = strings(d.files);
      out.push({
        reason: "limit",
        count: typeof d.skipped === "number" ? d.skipped : files.length,
        files,
        limit: typeof d.limit === "number" ? d.limit : undefined,
        inUse: typeof d.feeds === "number" ? d.feeds : undefined,
        since: a.first_seen,
      });
    }
  }
  return out;
}

/**
 * Why a file the provider selects has no feed, as far as the API tells:
 * - `cap` / `limit`: an open alert names it among the files skipped for lack of room;
 * - `room`: files were skipped for lack of room and core kept only the first names, this one not
 *   among them, so it may be one of the rest (API need A-41);
 * - `unread`: the alerts could not be read, so nothing says why;
 * - `pending`: nothing says it was skipped: its feed follows with the provider's next check.
 */
export type NoFeedReason = Skipped["reason"] | "room" | "unread" | "pending";

export function whyNoFeed(file: string, skipped: Skipped[], alertsRead: boolean): NoFeedReason {
  const named = skipped.find((s) => s.files.includes(file));
  if (named) return named.reason;
  if (skipped.some((s) => s.files.length < s.count)) return "room";
  return alertsRead ? "pending" : "unread";
}

// ---------------------------------------------------------------------------------------------
// Deleting feeds of a provider (feeds.md §1): a deleted feed's file goes into the provider's
// `exclude`, as a pattern that matches only it, so the file does not come back. Deleting several
// one by one would be as many changes; adding their files to `exclude` in one save of the
// provider deletes them together (`delete_unselected=true`).

/** How many entries `files` and `exclude` may each hold (config/validate.rs MAX_FILE_ENTRIES). */
export const EXCLUDE_CAP = 256;

/** A path as a pattern that matches only it (modules/download/glob.rs `escape`). */
export function globEscape(path: string): string {
  return path.includes("*") ? path.replace(/[\\*]/g, (c) => `\\${c}`) : path;
}

/**
 * The feeds core names when it refuses a provider save that stops selecting them (409, nothing
 * changed; config/store.rs): every feed the save would delete, not only the ones the edit meant.
 * Null for any other failure.
 */
export function unselectedIn(e: unknown): string[] | null {
  if (!(e instanceof ApiError) || e.status !== 409) return null;
  const m = /stops selecting feeds (.+); they will be deleted/.exec(e.message);
  return m?.[1] ? m[1].split(", ").filter((x) => x !== "") : null;
}

export interface BulkDelete {
  /** The provider with the files added to its exclude; null when there is no room for them. */
  next: FeedProviderDef | null;
  /** The entries that would be added. */
  adds: string[];
  /** How many exclude entries the provider would have. */
  total: number;
}

/** The provider save that deletes the feeds reading `files`. */
export function excludeFiles(p: FeedProviderDef, files: string[]): BulkDelete {
  const have = new Set(p.exclude ?? []);
  const adds = [...new Set(files.map(globEscape))].filter((x) => !have.has(x));
  const total = (p.exclude ?? []).length + adds.length;
  return { next: total > EXCLUDE_CAP ? null : { ...p, exclude: [...(p.exclude ?? []), ...adds] }, adds, total };
}

// ---------------------------------------------------------------------------------------------
// The file browser (feeds/api.rs listing): folders and names.

/** The Files tab's page sizes: a folder's entries (folders and files together), and search matches. */
export const FOLDER_PAGE = 500;
export const SEARCH_PAGE = 100;

/** A path's folder: up to and including its last `/` (`""`: the root). */
export function folderOf(path: string): string {
  return path.slice(0, path.lastIndexOf("/") + 1);
}

/** The folders on the way down to `prefix` (a folder, ending in `/`), each with its own prefix. */
export function crumbs(prefix: string): { name: string; prefix: string }[] {
  const out: { name: string; prefix: string }[] = [];
  let at = 0;
  for (let i = prefix.indexOf("/"); i >= 0; i = prefix.indexOf("/", at)) {
    out.push({ name: prefix.slice(at, i), prefix: prefix.slice(0, i + 1) });
    at = i + 1;
  }
  return out;
}

/** A folder's or file's name inside folder `prefix`: what follows it, a folder's last `/` left out. */
export function nameIn(prefix: string, key: string): string {
  const rest = key.slice(prefix.length);
  return rest.endsWith("/") ? rest.slice(0, -1) : rest;
}

// ---------------------------------------------------------------------------------------------

/** What a preset install still waits for, or why its feeds won't join the bundle. */
export function presetPendingText(p: PresetPending): string {
  const files = p.files.map(escapeControl).join(", ");
  const bundle = escapeControl(p.bundle);
  switch (p.state) {
    case "waiting":
      return `Waiting for the provider to list ${files}: each feed joins ${bundle} when it appears.`;
    case "source_changed":
      return `The provider now reads another source, so ${files} won't be added to ${bundle}. Add the feeds to the bundle yourself, or point the provider back and install the preset again.`;
    case "bundle_missing":
      return `The bundle ${bundle} no longer exists, so ${files} won't be added. Create it and install the preset again.`;
    case "refused":
      return `${bundle} refused the feeds${p.detail ? `: ${escapeControl(p.detail)}` : ""}. Fix the bundle and install the preset again.`;
  }
}

/** The backtest's `days` and `k` as core bounds them (outside, 400). */
export const BACKTEST_DAYS = queryRange("/api/ui/v1/feed-providers/{id}/backtest", "days");
export const BACKTEST_K = queryRange("/api/ui/v1/feed-providers/{id}/backtest", "k");

/**
 * The checks read so far as chart lines, one point an hour: how many worked and how many failed.
 * Until core keeps a provider's activity as series (API need A-14) this is all the history there
 * is to draw, and it reaches back only as far as the checks loaded.
 */
export function checksPerHour(checks: { t: string; ok: boolean }[]): ChartLine[] {
  if (checks.length === 0) return [];
  const hour = (t: string) => Math.floor(Date.parse(t) / 3_600_000) * 3600;
  const ok = new Map<number, number>();
  const failed = new Map<number, number>();
  let first = Infinity;
  let last = -Infinity;
  for (const c of checks) {
    const h = hour(c.t);
    if (!Number.isFinite(h)) continue;
    first = Math.min(first, h);
    last = Math.max(last, h);
    const into = c.ok ? ok : failed;
    into.set(h, (into.get(h) ?? 0) + 1);
  }
  if (!Number.isFinite(first)) return [];
  const points = (m: Map<number, number>) => {
    const out: [number, number][] = [];
    for (let h = first; h <= last; h += 3600) out.push([h, m.get(h) ?? 0]);
    return out;
  };
  return [
    { name: "worked", edge: null, labels: {}, points: points(ok) },
    { name: "failed", edge: null, labels: {}, points: points(failed) },
  ];
}

// ---------------------------------------------------------------------------------------------
// Live defaults (#70, decision record 0220 "Feed providers"; core's `config::feed_live`)

/** The key of a provider's resolved view: under its entity's, so whatever reads the entity again reads it too. */
export const providerResolvedKey = (id: string) => [...qk.entity("feed-providers", id), "resolved"] as const;

/** `GET feed-providers/{id}/resolved`: its intent, what it inherits, what it runs with, and where each field comes from. */
export function getProviderResolved(id: string, signal?: AbortSignal): Promise<ResolvedView> {
  return unwrap(client.GET("/api/ui/v1/feed-providers/{id}/resolved", { params: { path: { id } }, signal }));
}

export function useResolvedFeedProvider(id: string) {
  return useQuery({ queryKey: providerResolvedKey(id), queryFn: ({ signal }) => getProviderResolved(id, signal) });
}

/** `POST download-modules/{module}/resolve`: the same view for a draft of that module (its own fields and overrides); changes nothing. */
export function resolveProviderDraft(draft: Record<string, unknown>): Promise<ResolvedView> {
  const { module, ...rest } = draft;
  return unwrap(client.POST("/api/ui/v1/download-modules/{module}/resolve", { params: { path: { module: typeof module === "string" ? module : "" } }, body: rest }));
}

/** What a provider of `module` naming `preset` inherits, as core resolves it (a new provider, a preset being chosen). */
export function useProviderDraftResolved(module: string | undefined, preset: unknown) {
  return useQuery({
    queryKey: ["feed-provider-resolve", module ?? "", preset ?? null],
    queryFn: () => resolveProviderDraft({ module, preset: preset ?? null }),
    enabled: !!module,
    placeholderData: keepPreviousData,
    retry: false,
  });
}

/** Every feed preset the release ships. */
export function useFeedPresets() {
  return useQuery({ queryKey: qk.presets, queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feed-presets", { signal })) });
}

/** The bundled feed presets a provider of `module` can inherit from: those whose provider is of that module. */
export function useModulePresets(module: string | undefined) {
  const presets = useFeedPresets();
  return (presets.data ?? [])
    .filter((p) => (p.provider as { module?: unknown } | null | undefined)?.module === module)
    .map((p) => ({ id: p.id, title: p.title, params_schema: {}, description: p.description }));
}

/** What the module's form shows where nothing is inherited: the module's own defaults (it applies them to what it isn't given). */
export function moduleDisplay(module: ModuleInfo | undefined): unknown {
  const schema = module?.config_schema as SchemaRoot | undefined;
  return schema ? { config: defaultValue(schema, schema) ?? {} } : undefined;
}
