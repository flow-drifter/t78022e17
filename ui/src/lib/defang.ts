import type { Alert } from "@/api/types";
import { escapeControl } from "./text";

const DOMAIN_TOKEN = /(?<![\w-])[\w-]+(?:\.[\w-]+)+/g;

export function normalizeDomain(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, "");
}

function isFlaggedHost(host: string, flagged: ReadonlySet<string>): boolean {
  const lower = normalizeDomain(host);
  if (flagged.has(lower)) return true;
  for (const domain of flagged) {
    if (lower.endsWith("." + domain)) return true;
  }
  return false;
}

/** Collects lowercase domains identified by security alerts (`category_blocked`, `category_answered`). */
export function flaggedDomainsOf(alerts: readonly Alert[] | undefined): Set<string> {
  const flagged = new Set<string>();
  for (const alert of alerts ?? []) {
    if (alert.type !== "security") continue;
    if (alert.kind !== "category_blocked" && alert.kind !== "category_answered") continue;
    const d = (alert.details && typeof alert.details === "object" ? alert.details : null) as
      | { name?: unknown; qname?: unknown; domain?: unknown }
      | null;
    for (const raw of [d?.name, d?.qname, d?.domain]) {
      if (typeof raw === "string" && raw.includes(".")) {
        flagged.add(normalizeDomain(raw));
      }
    }
  }
  return flagged;
}

/** Restores defanged `[.]` spellings back to `.` for search filters and API queries. */
export function unfangDomain(text: string): string {
  return text.replaceAll("[.]", ".");
}

/**
 * Defangs standalone domains flagged by security alerts for display only, then escapes control
 * characters so control chars adjacent to a hostname (such as `\n` or `\t`) cannot defeat domain
 * tokenization. Never apply to rule text, filter values sent to Core, or exported files.
 */
export function displayText(text: string, flagged: ReadonlySet<string>): string {
  const defanged =
    flagged.size === 0
      ? text
      : text.replace(DOMAIN_TOKEN, (host) => (isFlaggedHost(host, flagged) ? host.replaceAll(".", "[.]") : host));
  return escapeControl(defanged);
}
