// Pure download URL validation and format/purpose helpers for the live console.
import type { FeedDef, IdentityInfo } from "@/api/types";
import { isOwnList } from "@/features/feeds/state";
import { FEED_FORMAT } from "@/lib/terms";

const SAFE_EXTENSION_PATH = /^\/browser-extension\/([A-Za-z0-9._+-]+)$/;
const SAFE_LIST_PATH = /^\/lists\/([A-Za-z0-9._/-]+)$/;

function parseHttpOrigin(raw: string | null | undefined): string | null {
  const trimmed = raw?.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    if (parsed.username || parsed.password) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function hasDotSegment(path: string): boolean {
  return path.split("/").some((segment) => segment === "." || segment === "..");
}

/**
 * Resolves a packaged browser extension download path against Core's downloads service URL.
 * Returns null if the downloads URL is missing/invalid or the path escapes `/browser-extension/`.
 */
export function resolveExtensionDownloadUrl(
  identity: Pick<IdentityInfo, "services"> | undefined,
  path: string | null | undefined,
): string | null {
  const origin = parseHttpOrigin(identity?.services.downloads);
  if (!origin || !path) return null;
  const match = SAFE_EXTENSION_PATH.exec(path);
  if (!match || match[1] === "." || match[1] === "..") return null;
  return origin + path;
}

/**
 * Resolves a published list or rules file URL against Core's downloads service URL.
 * Rejects traversal segments and non-`/lists/` paths, and never silently downgrades HTTPS to HTTP.
 */
export function resolveListDownloadUrl(
  identity: Pick<IdentityInfo, "services"> | undefined,
  path: string | null | undefined,
  preferHttp = false,
): string | null {
  const primary = preferHttp ? identity?.services.downloads_http : identity?.services.downloads;
  const origin = parseHttpOrigin(primary) ?? (preferHttp ? parseHttpOrigin(identity?.services.downloads) : null);
  if (!origin || !path || !SAFE_LIST_PATH.test(path) || hasDotSegment(path)) return null;
  return origin + path;
}

/**
 * Whether browser extension downloads are delivered over plain HTTP or viewed from an HTTP console.
 */
export function shouldWarnHttpDownloads(
  identity: Pick<IdentityInfo, "plain_http" | "services"> | undefined,
  pageProtocol: string = typeof window === "undefined" ? "https:" : window.location.protocol,
): boolean {
  if (pageProtocol === "http:" || identity?.plain_http) return true;
  const origin = parseHttpOrigin(identity?.services.downloads);
  return origin !== null && origin.startsWith("http://");
}

/**
 * Guidance when Core did not supply a downloads origin for this console session.
 * Core derives the address from its running downloads listener and request Host unless
 * `downloads.public_url` is set via Core's settings API (Administration has no public URL field).
 */
export function unavailableDownloadsMessage(purpose: string): string {
  return (
    `Core could not determine a downloads address. To ${purpose}, reopen the console using a reachable Core hostname or IP once the services are running. ` +
    "For a reverse proxy, set downloads.public_url via Core’s settings API to advertise the public HTTPS origin. " +
    "The proxy must forward a Host that Core accepts. An unrecognized public Host gets HTTP 403."
  );
}

/**
 * Whether a bundle takes the files of a provider in a format, by Core's rules. An ignore bundle takes none.
 */
export function bundleAcceptsFormat(purpose: string | null | undefined, format: string | null | undefined): boolean {
  const p = purpose ?? "block";
  if (p === "ignore") return false;
  if (p === "ids") return format === "suricata";
  if (format === "misp-warninglist") return p === "reference";
  return Boolean(format);
}

/** Whether a bundle takes a feed, by Core's rules: an ignore bundle only the admin's own, the others by format. */
export function bundleAcceptsFeed(purpose: string | null | undefined, feed: FeedDef): boolean {
  const format = feed.format ?? "adblock";
  return purpose === "ignore" ? isOwnList(feed) && format !== "misp-warninglist" : bundleAcceptsFormat(purpose, format);
}

/**
 * Human-readable feed format label from the shared vocabulary.
 */
export function feedFormatLabel(format: string | null | undefined): string {
  if (!format) return "Unknown";
  return FEED_FORMAT[format]?.label ?? format;
}
