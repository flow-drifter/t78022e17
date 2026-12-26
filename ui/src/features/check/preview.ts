// What a person may type or a record may hold as a name to check, and how to read a bundle's outcome.
// What a profile's lists do with a name is Core's answer (`POST profiles/{id}/check-name`).
import { isIpAddress, isIpv4Address, isIpv6Address } from "@/lib/ip";

/** What `response_checks: all` means for an allow. */
export const CHECKS_EVERY_ANSWER =
  "This profile checks every answer: names the answer points to and its addresses are still checked against the block lists, even after an allow.";

/** What to say of an Explain answer that is `partial`. */
export const PARTIAL_EXPLANATION =
  "This bundle has too many wildcard and regular expression rules to check here. None of them was checked, so the result can be wrong.";

/** What to say of an Explain answer whose `rewrite_order_unknown` is true. */
export const REWRITE_ORDER_UNKNOWN =
  "Several rewrite rules match, and which one answers is only known for a published version that Core can still read. The result shown can be wrong.";

const labels = (name: string) => name.toLowerCase().replace(/\.$/, "").split(".");

/** Whether `zone` is `name` or a parent of it, by whole labels. */
export function underZone(name: string, zone: string): boolean {
  const n = labels(name);
  const z = labels(zone);
  return z.length <= n.length && z.every((l, i) => l === n[n.length - z.length + i]);
}

/** An IPv4 or IPv6 address typed where a name belongs: Explain would match it as an answer address. */
export function isAddress(text: string): boolean {
  const t = text.trim().replace(/^\[|\]$/g, "");
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(t) || (t.includes(":") && /^[0-9a-f:.]+$/i.test(t));
}

/** The name as it goes on the wire: lower case, without the final dot, international names as A-labels. */
export function wireName(text: string): string | null {
  const t = text.trim().replace(/\.$/, "");
  if (!t || /[\s/?#@\\]/.test(t)) return null;
  // eslint-disable-next-line no-control-regex -- deciding whether the name needs converting
  if (/^[\x00-\x7f]*$/.test(t)) return t.toLowerCase();
  try {
    return new URL(`http://${t}`).hostname || null;
  } catch {
    return null;
  }
}

const DOMAIN_LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

/**
 * Normalizes and validates a name a record holds, rejecting empty or oversized labels, >253 chars and malformed
 * syntax. Text such as `192.0.2.7` is a name here: the record says it was asked for or answered as one.
 */
export function validateRecordedName(recorded: string): string | null {
  const trimmed = recorded.trim();
  if (!trimmed || trimmed.includes(":") || trimmed.endsWith("..")) return null;
  const name = wireName(trimmed);
  if (!name || name.length > 253) return null;
  if (name.split(".").some((label) => !DOMAIN_LABEL.test(label))) return null;
  return name;
}

/** Validates a domain name someone typed: as a recorded one, but an IP address is refused. */
export function validateDomainInput(input: string): string | null {
  const name = validateRecordedName(input);
  return name && !isAddress(name) && !isIpAddress(name) ? name : null;
}

/** Validates a bundle Check a name target: either a valid domain name or a strict IPv4/IPv6 address. */
export function validateBundleCheckInput(input: string): string | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  const bareIp = trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  if (isIpAddress(bareIp)) return bareIp;
  return validateDomainInput(trimmed);
}

/** The kind of an Explain outcome: `rewrite` and `host_mapping` are objects keyed by their name. */
export function outcomeName(outcome: unknown): string {
  if (typeof outcome === "string") return outcome;
  if (outcome && typeof outcome === "object") return Object.keys(outcome)[0] ?? "other";
  return "other";
}

/**
 * Whether a `host_mapping` outcome rewrites the reply rather than blocking: Core and Edge only
 * rewrite a hosts mapping when the profile's `block_response` is `null_ip` and the mapped IPs
 * contain an address matching the requested query family (`A` -> IPv4, `AAAA` -> IPv6).
 */
export function hostMappingRewrites(
  outcome: unknown,
  qtype: string | null | undefined = "A",
  blockResponseType = "null_ip",
): boolean {
  if (blockResponseType !== "null_ip" || !outcome || typeof outcome !== "object") return false;
  const ips = (outcome as { host_mapping?: unknown }).host_mapping;
  if (!Array.isArray(ips)) return false;
  const qt = (qtype || "A").toUpperCase();
  if (qt === "A") return ips.some((ip) => typeof ip === "string" && isIpv4Address(ip));
  if (qt === "AAAA") return ips.some((ip) => typeof ip === "string" && isIpv6Address(ip));
  return false;
}

/**
 * Whether a rewrite or a host mapping answers with records. A `$dnsrewrite` that returns only an
 * error code, or NOERROR with nothing, is a refusal: core counts it as a block (logs/record.rs
 * `answered`), and so does a trial.
 */
export function answersWithRecords(
  outcome: unknown,
  qtype: string | null | undefined = "A",
  blockResponseType = "null_ip",
): boolean {
  if (!outcome || typeof outcome !== "object") return false;
  const o = outcome as { host_mapping?: unknown; rewrite?: { cname?: unknown; rcode?: unknown; records?: unknown } };
  if (Array.isArray(o.host_mapping)) return hostMappingRewrites(outcome, qtype, blockResponseType);
  if (!o.rewrite || typeof o.rewrite !== "object") return false;
  if (typeof o.rewrite.cname === "string") return true;
  return Array.isArray(o.rewrite.records) && o.rewrite.records.length > 0;
}
