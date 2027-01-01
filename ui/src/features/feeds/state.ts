import type { BundleDef, FeedDef, FeedProviderDef, FeedStatus } from "@/api/types";
import { effectiveOptions, formatOptionKeys } from "@/lib/feed-formats";
import type { DeclaredSettings } from "@/lib/import-file";
import { escapeControl } from "@/lib/text";

type Counts = { dns?: number; ip?: number; browser?: number } | null | undefined;

/** A manual feed of the admin's own, whose file can be edited: no provider's, and none of Picket's own lists. */
export const isOwnList = (feed: Pick<FeedDef, "provider" | "picket">) => !feed.provider && !feed.picket;

/** Where a feed's rules come from: its provider by name, or by ID while the name isn't known (deleted, or not read). */
export function feedSource(feed: Pick<FeedDef, "provider" | "picket">, providers: readonly FeedProviderDef[] | undefined) {
  if (feed.provider) return escapeControl(providers?.find((p) => p.id === feed.provider)?.name || feed.provider);
  return feed.picket ? "Picket" : "Manual";
}

/** Entries over all rule types. */
export const sum = (c: Counts) => (c?.dns ?? 0) + (c?.ip ?? 0) + (c?.browser ?? 0);

// ---------------------------------------------------------------------------------------------
// State in words

export type FeedState =
  | "off"
  | "failing"
  | "rejected"
  | "change_rejected"
  | "held"
  | "change_held"
  | "retry"
  | "busy"
  | "provider_off"
  | "empty"
  | "ok";

type Providers = readonly Pick<FeedProviderDef, "id" | "enabled">[] | undefined;

/** Nothing checks its feeds then. Unknown, and so false, while the providers aren't read. */
const hasDisabledProvider = (feed: Pick<FeedDef, "provider">, providers: Providers) =>
  Boolean(feed.provider && providers?.some((p) => p.id === feed.provider && p.enabled === false));

/** One word for where a feed stands, worst first. A provider feed is checked; a manual list is not. */
export function feedState(feed: Pick<FeedDef, "enabled" | "provider">, st: FeedStatus | undefined, providers?: Providers): FeedState | null {
  if (feed.enabled === false) return "off";
  if (!st) return null;
  if (st.failures > 0) return "failing";
  if (st.pending_update?.status === "rejected") return "rejected";
  if (st.parser?.state === "rejected") return "change_rejected";
  if (st.pending_update?.status === "held") return "held";
  if (st.parser?.state === "held") return "change_held";
  if (st.manual_retry_at) return "retry";
  if (st.busy) return "busy";
  if (hasDisabledProvider(feed, providers)) return "provider_off";
  if (sum(st.totals) + st.original_signatures === 0) return "empty";
  return "ok";
}

export const FEED_STATE = {
  off: { label: "Disabled", tone: "neutral" },
  failing: { label: "Checks failing", tone: "critical" },
  rejected: { label: "Update rejected", tone: "critical" },
  // Changed settings or a new parser: the feed's file read again, not a download.
  change_rejected: { label: "Change not applied", tone: "critical" },
  held: { label: "Update held", tone: "attention" },
  change_held: { label: "Change needs approval", tone: "attention" },
  retry: { label: "Update waiting to run", tone: "attention" },
  busy: { label: "Updating now", tone: "info" },
  provider_off: { label: "Provider disabled", tone: "neutral" },
  empty: { label: "No entries", tone: "neutral" },
  ok: { label: "Up to date", tone: "ok" },
} as const satisfies Record<FeedState, { label: string; tone: string }>;

/** The mark of something disabled, or of a feed whose provider is. Undefined for anything else. */
export function disabledLabel(item: Pick<FeedDef, "enabled" | "provider"> | undefined, providers?: Providers): string | undefined {
  if (item?.enabled === false) return FEED_STATE.off.label;
  return item && hasDisabledProvider(item, providers) ? FEED_STATE.provider_off.label : undefined;
}

/** Something of the feed waits for approval or was refused: a download, or a change of how its file is read. */
export function hasHeldOrRejected(st: FeedStatus | undefined): boolean {
  return [st?.pending_update?.status, st?.parser?.state].some((s) => s === "held" || s === "rejected");
}

/** The bundles a feed is a member of. */
export function bundlesOf(id: string, bundles: readonly BundleDef[] | undefined): BundleDef[] {
  return (bundles ?? []).filter((b) => (b.feeds ?? []).some((f) => f.feed === id));
}

/**
 * The effective value of a format option an export declares, normalized to a string so malformed
 * non-string header values (e.g. `{"domains_as": 42}`) still trigger a mismatch and render safely
 * without crashing. Undefined for a format without the option.
 */
export function declaredOption(
  declared: Pick<DeclaredSettings, "format" | "format_options"> | null | undefined,
  option: "domains_as" | "bare_ips",
): string | undefined {
  const format = declared?.format as FeedDef["format"];
  if (!declared || !format || !formatOptionKeys(format).includes(option)) return undefined;
  const opts = declared.format_options;
  const raw =
    opts && typeof opts === "object" && !Array.isArray(opts) && Object.hasOwn(opts, option)
      ? (opts as Record<string, unknown>)[option]
      : undefined;
  if (raw === undefined || raw === null) return effectiveOptions({ format })[option];
  return typeof raw === "string" ? raw : JSON.stringify(raw);
}

/** The first option that is on or off in the feed (`reads`) and the other way in an export. */
function differentFlag(declared: unknown, reads: ReturnType<typeof effectiveOptions>): string | undefined {
  const theirs = (declared && typeof declared === "object" ? declared : {}) as Record<string, unknown>;
  return (["literal_punycode", "all_as_dns", "important_all_as_dns"] as const).find((o) => reads[o] !== undefined && (theirs[o] ?? false) !== reads[o]);
}

/**
 * Why core would refuse an export for this feed (feeds/transfer.rs `same_format` and
 * `mixed_format_settings`), from what the export declares: mixed format settings, the format its
 * entries were read in, that format's effective options, and MISP list type when known. An export
 * that leaves an option out and one that spells out its default are the same. Null when they
 * read alike, or when the export does not say its format (core decides).
 */
export function importMismatch(
  declared: Pick<DeclaredSettings, "format" | "format_options" | "misp_type" | "mixed_format_settings"> | null | undefined,
  feed?: Pick<FeedDef, "format" | "format_options">,
  currentMispType?: string | null,
): string | null {
  if (declared?.mixed_format_settings) {
    return "This export contains entries accepted under mixed format or domain-matching settings and cannot be imported as a single format.";
  }
  if (!feed || !declared?.format) return null;
  const ours = feed.format ?? "adblock";
  if (declared.format !== ours) return `The export's entries were read as ${declared.format} and this feed reads ${ours}: replacing and merging need the same format.`;
  const options = declared.format_options;
  const strict = options && typeof options === "object" && "strict_hostnames" in options ? options.strict_hostnames : false;
  if (strict !== (feed.format_options?.strict_hostnames ?? false)) return "The export and feed use different strict hostname settings.";
  const reads = effectiveOptions(feed);
  const [a, b] = [declaredOption(declared, "domains_as"), reads.domains_as];
  if (a !== b) return `The export's names match ${a ?? ""} and this feed's ${b ?? ""} (format_options.domains_as): replacing and merging need the same.`;
  const [c, d] = [declaredOption(declared, "bare_ips"), reads.bare_ips];
  if (c !== d) return `The export's setting for lines that are only an address is ${c ?? ""} and this feed's ${d ?? ""} (format_options.bare_ips): replacing and merging need the same.`;
  const flag = differentFlag(options, reads);
  if (flag) return `The export and feed use different format_options.${flag} settings: replacing and merging need the same.`;
  if (ours === "misp-warninglist" && currentMispType && declared.misp_type && declared.misp_type !== currentMispType) {
    return `This MISP warninglist has type ${declared.misp_type} and this feed holds ${currentMispType}: replacing and merging need the same MISP list type.`;
  }
  return null;
}
