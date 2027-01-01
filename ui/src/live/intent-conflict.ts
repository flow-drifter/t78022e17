import { ApiError, StaleEntity } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import type { Composed } from "@/api/queries/entities";
import type { FeedDef, FeedProviderDef, ResolvedView } from "@/api/types";
import {
  FEED_LAYERS,
  FEED_PROVIDER_LAYERS,
  at,
  isPlain,
  mergeIntents,
  overlapsOf,
  sameJson,
  storedIntent,
  type Layers,
} from "@/features/lists/inherit";
import { LITERAL_HEADERS } from "@/lib/secret-refs";

/** Snapshot of the entity's stored intent and server revision captured when editing began. */
export interface IntentBaseline<T> {
  stored: T;
  revision: string | null;
}

/**
 * Conflict state held by a settings form after a competing write touched one or more of the
 * fields the operator edited. Keeping `currentStored` and `currentRevision` lets an explicit
 * reviewed retry detect if yet another competing edit landed while the operator was reviewing.
 */
export interface IntentConflict<T> {
  current: ResolvedView;
  currentStored: T;
  currentRevision: string | null;
  fields: string[];
  count: number;
}

/**
 * Thrown by a conditional-save composer when a competing write conflicts with the operator's
 * edits. Subclasses `StaleEntity` so `composedWrite` does not silently retry over it.
 */
export class IntentConflictError<T = Record<string, unknown>> extends StaleEntity<ResolvedView> {
  readonly currentStored: T;
  readonly currentRevision: string | null;
  readonly fields: string[];

  constructor(current: ResolvedView, currentStored: T, currentRevision: string | null, fields: string[]) {
    super(current);
    this.currentStored = currentStored;
    this.currentRevision = currentRevision;
    this.fields = fields;
  }
}

export function isIntentChangedError(error: unknown): error is ApiError {
  return error instanceof ApiError && error.status === 409 && error.code === "intent_changed";
}

function asPlainObject(value: unknown, noun: string): Record<string, unknown> {
  if (!isPlain(value)) {
    throw new Error(`Core could not read what this ${noun} sets here, so it was not changed.`);
  }
  return value;
}

const LITERAL_HEADER_SET: ReadonlySet<string> = new Set(LITERAL_HEADERS);

function isLiteralHeader(name: string): boolean {
  return LITERAL_HEADER_SET.has(name.trim().toLowerCase());
}

type HeaderEntry = { key: string; value: unknown };

function headerEntriesByLowerName(obj: unknown): Map<string, HeaderEntry> {
  const out = new Map<string, HeaderEntry>();
  if (!isPlain(obj) || !isPlain(obj.config) || !isPlain(obj.config.headers)) return out;
  for (const [key, value] of Object.entries(obj.config.headers)) {
    if (value !== undefined) out.set(key.toLowerCase(), { key, value });
  }
  return out;
}

/**
 * Normalizes a provider intent for key-by-key conflict detection and merging: an empty
 * `config.headers: {}` object is stripped so it does not act as a single leaf that collides with
 * unrelated header additions.
 */
function normalizeProviderForMerge(raw: unknown): Record<string, unknown> {
  const out = storedIntent(raw, FEED_PROVIDER_LAYERS);
  if (isPlain(out.config) && isPlain(out.config.headers) && Object.keys(out.config.headers).length === 0) {
    const nextConfig = { ...out.config };
    Reflect.deleteProperty(nextConfig, "headers");
    if (Object.keys(nextConfig).length === 0) Reflect.deleteProperty(out, "config");
    else out.config = nextConfig;
  }
  return out;
}

const PROVIDER_DESTINATION_PATHS = [
  "module",
  "preset",
  "config.url",
  "config.base_url",
  "config.owner",
  "config.repo",
  "config.project",
  "config.folder",
  "config.branch",
] as const;

function changedProviderDestinations(base: Record<string, unknown>, side: Record<string, unknown>): string[] {
  return PROVIDER_DESTINATION_PATHS.filter((path) => !sameJson(at(side, path), at(base, path)));
}

function changedProviderCredentials(base: Record<string, unknown>, side: Record<string, unknown>): string[] {
  const out: string[] = [];
  if (!sameJson(at(side, "config.token"), at(base, "config.token"))) {
    out.push("config.token");
  }
  const baseHeaders = headerEntriesByLowerName(base);
  const sideHeaders = headerEntriesByLowerName(side);
  for (const lower of new Set([...baseHeaders.keys(), ...sideHeaders.keys()])) {
    const b = baseHeaders.get(lower);
    const s = sideHeaders.get(lower);
    const key = s?.key ?? b?.key ?? lower;
    if (isLiteralHeader(key)) continue;
    if (!sameJson(s?.value, b?.value)) out.push(`config.headers.${key}`);
  }
  return out;
}

export function findProviderConflicts(baseRaw: unknown, mineRaw: unknown, theirsRaw: unknown): string[] {
  const base = normalizeProviderForMerge(baseRaw);
  const mine = normalizeProviderForMerge(mineRaw);
  const theirs = normalizeProviderForMerge(theirsRaw);
  const conflicts = new Set(overlapsOf(base, mine, theirs, FEED_PROVIDER_LAYERS));

  // Case-insensitive HTTP header collisions (e.g. "Authorization" vs "authorization").
  const baseH = headerEntriesByLowerName(base);
  const mineH = headerEntriesByLowerName(mine);
  const theirsH = headerEntriesByLowerName(theirs);
  for (const lower of new Set([...baseH.keys(), ...mineH.keys(), ...theirsH.keys()])) {
    const b = baseH.get(lower);
    const m = mineH.get(lower);
    const t = theirsH.get(lower);
    if (sameJson(m, b) || sameJson(t, b) || sameJson(m, t)) continue;
    conflicts.add(`config.headers.${m?.key ?? t?.key ?? b?.key ?? lower}`);
  }

  // Never silently merge a source destination change from one writer with a credential edit from another.
  const mineDest = changedProviderDestinations(base, mine);
  const theirsDest = changedProviderDestinations(base, theirs);
  const mineCred = changedProviderCredentials(base, mine);
  const theirsCred = changedProviderCredentials(base, theirs);
  if (mineDest.length > 0 && theirsCred.length > 0) {
    for (const p of [...mineDest, ...theirsCred]) conflicts.add(p);
  }
  if (theirsDest.length > 0 && mineCred.length > 0) {
    for (const p of [...theirsDest, ...mineCred]) conflicts.add(p);
  }

  return [...conflicts].sort((a, b) => a.localeCompare(b));
}

function stripCompetingHeaderCaseVariants(
  baseRaw: Record<string, unknown>,
  mineRaw: Record<string, unknown>,
  theirsNorm: Record<string, unknown>,
): Record<string, unknown> {
  if (!isPlain(theirsNorm.config) || !isPlain(theirsNorm.config.headers)) return theirsNorm;
  const baseH = headerEntriesByLowerName(baseRaw);
  const mineH = headerEntriesByLowerName(mineRaw);
  const mineChangedLower = new Set<string>();
  for (const lower of new Set([...baseH.keys(), ...mineH.keys()])) {
    if (!sameJson(mineH.get(lower), baseH.get(lower))) mineChangedLower.add(lower);
  }
  if (mineChangedLower.size === 0) return theirsNorm;

  const filteredHeaders: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(theirsNorm.config.headers)) {
    const lower = key.toLowerCase();
    const mineEntry = mineH.get(lower);
    if (mineChangedLower.has(lower) && mineEntry?.key !== key) continue;
    filteredHeaders[key] = value;
  }
  const nextConfig = { ...theirsNorm.config };
  if (Object.keys(filteredHeaders).length === 0) Reflect.deleteProperty(nextConfig, "headers");
  else nextConfig.headers = filteredHeaders;
  const next = { ...theirsNorm };
  if (Object.keys(nextConfig).length === 0) Reflect.deleteProperty(next, "config");
  else next.config = nextConfig;
  return next;
}

function mergeProviderIntents(
  baseRaw: Record<string, unknown>,
  mineRaw: Record<string, unknown>,
  theirsRaw: Record<string, unknown>,
): FeedProviderDef {
  const baseNorm = normalizeProviderForMerge(baseRaw);
  const mineNorm = normalizeProviderForMerge(mineRaw);
  const theirsNorm = stripCompetingHeaderCaseVariants(baseRaw, mineRaw, normalizeProviderForMerge(theirsRaw));
  const merged = mergeIntents(baseNorm, mineNorm, theirsNorm, FEED_PROVIDER_LAYERS);

  // Preserve `preset` omission when neither side stored a preset reference.
  if (
    merged.preset === null &&
    !Object.hasOwn(baseRaw, "preset") &&
    !Object.hasOwn(mineRaw, "preset") &&
    !Object.hasOwn(theirsRaw, "preset")
  ) {
    Reflect.deleteProperty(merged, "preset");
  }

  // Preserve explicit `null` route clears (`proxy: null`, `trust_store: null`) when the user cleared them.
  for (const key of ["proxy", "trust_store"] as const) {
    if (merged[key] === undefined && mineRaw[key] === null && !sameJson(mineNorm[key], baseNorm[key])) {
      merged[key] = null;
    }
  }

  // Preserve explicit empty `config.headers: {}` when the user cleared all headers and none remain.
  const mineHadEmptyHeaders =
    isPlain(mineRaw.config) && isPlain(mineRaw.config.headers) && Object.keys(mineRaw.config.headers).length === 0;
  if (mineHadEmptyHeaders) {
    const cfg = isPlain(merged.config) ? { ...merged.config } : {};
    if (!isPlain(cfg.headers) || Object.keys(cfg.headers).length === 0) {
      cfg.headers = {};
      merged.config = cfg;
    }
  }

  return merged;
}

export function findFeedConflicts(baseRaw: unknown, mineRaw: unknown, theirsRaw: unknown): string[] {
  return overlapsOf(
    storedIntent(baseRaw, FEED_LAYERS),
    storedIntent(mineRaw, FEED_LAYERS),
    storedIntent(theirsRaw, FEED_LAYERS),
    FEED_LAYERS,
  );
}

function mergeFeedIntents(
  baseRaw: Record<string, unknown>,
  mineRaw: Record<string, unknown>,
  theirsRaw: Record<string, unknown>,
): FeedDef {
  const merged = mergeIntents(
    storedIntent(baseRaw, FEED_LAYERS),
    storedIntent(mineRaw, FEED_LAYERS),
    storedIntent(theirsRaw, FEED_LAYERS),
    FEED_LAYERS,
  );
  // Keep immutable server-owned metadata present on the stored record (matching applyFeedSettingsDraft).
  for (const key of ["provider", "file", "system"] as const) {
    if (Object.hasOwn(theirsRaw, key) && theirsRaw[key] !== undefined) {
      merged[key] = theirsRaw[key];
    }
  }
  return merged;
}

async function composeIntentSave<T extends Record<string, unknown>>(opts: {
  noun: string;
  fetchResolved: () => Promise<ResolvedView>;
  base: IntentBaseline<T>;
  mine: T;
  reviewed: IntentConflict<T> | null;
  layers: Layers;
  findConflicts: (base: unknown, mine: unknown, theirs: unknown) => string[];
  merge: (base: Record<string, unknown>, mine: Record<string, unknown>, theirs: Record<string, unknown>) => T;
}): Promise<Composed<T>> {
  const current = await opts.fetchResolved();
  const currentStored = asPlainObject(current.stored, opts.noun) as T;
  const currentRevision = current.revision ?? null;

  if (opts.reviewed === null) {
    const conflicts = opts.findConflicts(opts.base.stored, opts.mine, currentStored);
    if (conflicts.length > 0) {
      throw new IntentConflictError(current, currentStored, currentRevision, conflicts);
    }
  } else {
    const movedSinceReview =
      opts.reviewed.currentRevision !== currentRevision ||
      !sameJson(
        storedIntent(opts.reviewed.currentStored, opts.layers),
        storedIntent(currentStored, opts.layers),
      );
    if (movedSinceReview) {
      // Compare against the reviewed state with only the operator's edits applied so an unrelated
      // edit that landed in `reviewed` and changed again in `current` is not misreported.
      const reviewedMine = opts.merge(opts.base.stored, opts.mine, opts.reviewed.currentStored);
      const repeated = opts.findConflicts(opts.reviewed.currentStored, reviewedMine, currentStored);
      if (repeated.length > 0) {
        throw new IntentConflictError(current, currentStored, currentRevision, repeated);
      }
    }
  }

  const body = opts.merge(opts.base.stored, opts.mine, currentStored);
  return {
    body,
    revision: currentRevision ?? undefined,
  };
}

export function fetchFeedResolved(id: string): Promise<ResolvedView> {
  return unwrap(client.GET("/api/ui/v1/feeds/{id}/resolved", { params: { path: { id } } }));
}

export function fetchProviderResolved(id: string): Promise<ResolvedView> {
  return unwrap(client.GET("/api/ui/v1/feed-providers/{id}/resolved", { params: { path: { id } } }));
}

export function composeFeedSettingsSave(
  id: string,
  base: IntentBaseline<FeedDef>,
  mine: FeedDef,
  reviewed: IntentConflict<FeedDef> | null,
): Promise<Composed<FeedDef>> {
  return composeIntentSave<FeedDef>({
    noun: "feed",
    fetchResolved: () => fetchFeedResolved(id),
    base,
    mine,
    reviewed,
    layers: FEED_LAYERS,
    findConflicts: findFeedConflicts,
    merge: mergeFeedIntents,
  });
}

export function composeProviderSettingsSave(
  id: string,
  base: IntentBaseline<FeedProviderDef>,
  mine: FeedProviderDef,
  reviewed: IntentConflict<FeedProviderDef> | null,
): Promise<Composed<FeedProviderDef>> {
  return composeIntentSave<FeedProviderDef>({
    noun: "feed provider",
    fetchResolved: () => fetchProviderResolved(id),
    base,
    mine,
    reviewed,
    layers: FEED_PROVIDER_LAYERS,
    findConflicts: findProviderConflicts,
    merge: mergeProviderIntents,
  });
}

/**
 * Advances a form's conflict state without claiming a repeated change when the server revision
 * did not move since the operator last saw the conflict banner.
 */
export function nextIntentConflict<T>(
  prev: IntentConflict<T> | null,
  next: {
    current: ResolvedView;
    currentStored: T;
    currentRevision: string | null;
    fields: string[];
  },
): IntentConflict<T> {
  const sameRevision =
    prev !== null && next.currentRevision !== null && prev.currentRevision === next.currentRevision;
  return {
    current: next.current,
    currentStored: next.currentStored,
    currentRevision: next.currentRevision,
    fields: next.fields,
    count: sameRevision ? prev.count : (prev?.count ?? 0) + 1,
  };
}

/**
 * Builds conflict state after Core still returns `409 intent_changed` beyond the compose retries,
 * computing overlapping fields against the freshly fetched stored intent.
 */
export function resolveIntentChangedConflict<T extends Record<string, unknown>>(opts: {
  kind: "feed" | "provider";
  base: IntentBaseline<T>;
  mine: T;
  latest: ResolvedView | null;
  fallbackView: ResolvedView;
  prev: IntentConflict<T> | null;
}): IntentConflict<T> {
  const latestStored = opts.latest && isPlain(opts.latest.stored) ? (opts.latest.stored as T) : null;
  const currentStored = latestStored ?? opts.prev?.currentStored ?? opts.base.stored;
  const currentRevision = opts.latest?.revision ?? opts.prev?.currentRevision ?? null;
  const find = opts.kind === "feed" ? findFeedConflicts : findProviderConflicts;
  const computed = latestStored ? find(opts.base.stored, opts.mine, latestStored) : [];
  const fields = computed.length > 0 ? computed : (opts.prev?.fields ?? []);
  return nextIntentConflict(opts.prev, {
    current: opts.latest ?? opts.prev?.current ?? opts.fallbackView,
    currentStored,
    currentRevision,
    fields,
  });
}

const FEED_FIELD_LABELS: Record<string, string> = {
  name: "Name",
  enabled: "Enabled",
  category: "Category",
  format: "Format",
  "format_options.domains_as": "Domain matching",
  "format_options.bare_ips": "Lines with only an address",
  "format_options.literal_punycode": "Invalid xn-- names",
  "format_options.all_as_dns": "Block $all, $document and $popup rules in DNS",
  "format_options.important_all_as_dns": "Block $all, $document and $popup rules with $important in DNS",
  "format_options.strict_hostnames": "Strict hostnames",
  "update_gates.max_change_ratio": "Change limit (%)",
  "update_gates.min_change_allowance": "Changes always allowed",
  "update_gates.confirm_after": "Confirmation delay",
  "update_gates.max_parse_error_ratio": "Unreadable lines (%)",
  "update_gates.reject_drop_ratio": "Large drop (%)",
  "update_gates.reject_drop_min_entries": "Large drop applies from",
  "update_gates.min_entries": "Fewest entries",
  "update_gates.max_entries": "Most entries",
  "modes.dns": "DNS rules",
  "modes.ip": "IP rules",
  "modes.browser": "Browser rules",
  "modes.suricata": "Original Suricata signatures",
};

const PROVIDER_FIELD_LABELS: Record<string, string> = {
  name: "Name",
  enabled: "Enabled",
  module: "Module",
  preset: "Preset",
  proxy: "Proxy",
  trust_store: "Trust store",
  trigger: "Check schedule",
  "config.url": "URL",
  "config.base_url": "Base URL",
  "config.owner": "Repository owner",
  "config.repo": "Repository name",
  "config.project": "Project path",
  "config.folder": "Folder",
  "config.branch": "Branch",
  "config.token": "Token secret",
  "config.archive": "Archive format",
  "config.suricata_version": "Suricata version",
  "config.min_risk_score": "Minimum risk score",
};

const BUNDLE_FIELD_LABELS: Record<string, string> = {
  name: "Name",
  purpose: "Purpose",
  feeds: "Member feeds",
  hot_max_mib: "Memory cap",
  pattern_budget_mib: "Pattern budget",
  ignore: "Ignore bundle",
};

export function describeConflictField(kind: "feed" | "provider" | "bundle", path: string): string {
  let table = PROVIDER_FIELD_LABELS;
  if (kind === "feed") table = FEED_FIELD_LABELS;
  else if (kind === "bundle") table = BUNDLE_FIELD_LABELS;
  if (table[path]) return table[path];
  if (kind === "provider" && path.startsWith("config.headers.")) {
    const header = path.slice("config.headers.".length).replaceAll("~1", ".").replaceAll("~0", "~");
    return `${header} header`;
  }
  return path.replaceAll("~1", ".").replaceAll("~0", "~");
}

export function formatConflictMessage(
  kind: "feed" | "provider" | "bundle",
  fields: readonly string[],
  count: number,
): string {
  let noun = "feed provider";
  if (kind === "feed") noun = "feed";
  else if (kind === "bundle") noun = "bundle";
  const labels = [...new Set(fields.map((f) => describeConflictField(kind, f)))];
  const subject = labels.length > 0 ? ` (${labels.join(", ")})` : "";
  if (count > 1) {
    return `This ${noun} changed again while you were reviewing${subject} (conflict #${count}). Your draft was kept: reload to discard your changes, or review and save again.`;
  }
  return `This ${noun} changed elsewhere since you started editing${subject}. Your draft was kept: reload to see the latest saved settings, or save your changes over them.`;
}
