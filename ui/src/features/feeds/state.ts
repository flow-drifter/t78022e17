import type { BundleDef, FeedDef, FeedStatus } from "@/api/types";
import { effectiveOptions } from "@/lib/feed-formats";
import type { DeclaredSettings } from "@/lib/import-file";

type Counts = { dns?: number; ip?: number; browser?: number } | null | undefined;

/** Entries over all rule types. */
export const sum = (c: Counts) => (c?.dns ?? 0) + (c?.ip ?? 0) + (c?.browser ?? 0);

// ---------------------------------------------------------------------------------------------
// State in words

export type FeedState = "off" | "failing" | "rejected" | "held" | "retry" | "busy" | "empty" | "ok";

/** One word for where a feed stands, worst first. A provider feed is checked; a manual list is not. */
export function feedState(feed: Pick<FeedDef, "enabled">, st: FeedStatus | undefined): FeedState | null {
  if (feed.enabled === false) return "off";
  if (!st) return null;
  if (st.failures > 0) return "failing";
  if (st.pending_update?.status === "rejected") return "rejected";
  if (st.pending_update?.status === "held") return "held";
  if (st.manual_retry_at) return "retry";
  if (st.busy) return "busy";
  if (sum(st.totals) + st.original_signatures === 0) return "empty";
  return "ok";
}

export const FEED_STATE = {
  off: { label: "Off", tone: "neutral" },
  failing: { label: "Checks failing", tone: "critical" },
  rejected: { label: "Update rejected", tone: "critical" },
  held: { label: "Update held", tone: "attention" },
  retry: { label: "Update waiting to run", tone: "attention" },
  busy: { label: "Updating now", tone: "info" },
  empty: { label: "No entries", tone: "neutral" },
  ok: { label: "Up to date", tone: "ok" },
} as const satisfies Record<FeedState, { label: string; tone: string }>;

/** The bundles a feed is a member of. */
export function bundlesOf(id: string, bundles: BundleDef[] | undefined): BundleDef[] {
  return (bundles ?? []).filter((b) => (b.feeds ?? []).some((f) => f.feed === id));
}

/**
 * The effective `domains_as` value an export declares for a `plain` list, normalized to a string
 * so malformed non-string header values (e.g. `{"domains_as": 42}`) still trigger a mismatch and
 * render safely without crashing.
 */
export function declaredDomainsAs(declared: Pick<DeclaredSettings, "format" | "format_options"> | null | undefined): string | undefined {
  if (!declared?.format || declared.format !== "plain") return undefined;
  const opts = declared.format_options;
  const raw =
    opts && typeof opts === "object" && !Array.isArray(opts) && Object.hasOwn(opts, "domains_as")
      ? (opts as Record<string, unknown>).domains_as
      : undefined;
  if (raw === undefined || raw === null) return "exact";
  return typeof raw === "string" ? raw : JSON.stringify(raw);
}

/**
 * Why core would refuse an export for this feed (feeds/transfer.rs `same_format` and
 * `mixed_format_settings`), from what the export declares: mixed format settings, the format its
 * entries were read in, that format's effective options, and MISP list type when known. An export
 * without `domains_as` and one that says `exact` are the same to a plain feed. Null when they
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
  const [a, b] = [declaredDomainsAs(declared), effectiveOptions(feed).domains_as];
  if (a !== b) return `The export's names match ${a ?? ""} and this feed's ${b ?? ""} (format_options.domains_as): replacing and merging need the same.`;
  if (ours === "misp-warninglist" && currentMispType && declared.misp_type && declared.misp_type !== currentMispType) {
    return `This MISP warninglist has type ${declared.misp_type} and this feed holds ${currentMispType}: replacing and merging need the same MISP list type.`;
  }
  return null;
}
