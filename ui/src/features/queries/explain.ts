// What a bundle's Explain answer says, in words. Explain reads the bundle's rules as its feeds
// stand now (picket-rules' reference matcher): "today's lists", never what an edge had applied.
import { client, unwrap } from "@/api/http";
import type { Explanation } from "@/api/types";

export type ExplainTone = "critical" | "ok" | "neutral" | "info";

/**
 * `GET bundles/{id}/explain`: how the bundle's current rules decide a name. `who` is what rules
 * with a client modifier look at: the source address ($client), the device's name ($client)
 * and the profile that answers ($ctag). Without them such rules do not match.
 */
export const fetchExplain = (bundle: string, name: string, qtype: string | undefined, signal?: AbortSignal, who: { sourceAddr?: string; client?: string; tags?: string } = {}) =>
  unwrap(
    client.GET("/api/ui/v1/bundles/{id}/explain", {
      params: { path: { id: bundle }, query: { name, qtype: qtype || undefined, source_addr: who.sourceAddr || undefined, client: who.client || undefined, tags: who.tags || undefined } },
      signal,
    }),
  );

/** Whether an outcome is a match that blocks, allows, or neither. */
export function outcomeKind(outcome: unknown): "block" | "allow" | "exception" | "none" | "scope" | "replace" | "other" {
  if (outcome === "block") return "block";
  if (outcome === "allow") return "allow";
  if (outcome === "exception") return "exception";
  if (outcome === "none") return "none";
  if (outcome === "in_scope") return "scope";
  if (outcome && typeof outcome === "object" && ("rewrite" in outcome || "host_mapping" in outcome)) return "replace";
  return "other";
}

/** One bundle's answer as a sentence: "With today's lists, the bundle b blocks this name." */
export function outcomeText(e: Pick<Explanation, "outcome" | "bundle">, subject: "this name" | "this address" = "this name"): { tone: ExplainTone; text: string } {
  const o = e.outcome;
  switch (outcomeKind(o)) {
    case "block":
      return { tone: "critical", text: `With today's lists, the bundle ${e.bundle} blocks ${subject}.` };
    case "none":
      return { tone: "neutral", text: `With today's lists, no rule of the bundle ${e.bundle} matches ${subject}.` };
    case "allow":
      return { tone: "ok", text: `With today's lists, a rule of the bundle ${e.bundle} allows ${subject}.` };
    case "exception":
      // An exception passes over this bundle only (picket-rules `Outcome::Exception`): other block bundles are still read.
      return { tone: "info", text: `With today's lists, an exception rule of the bundle ${e.bundle} passes ${subject} over that bundle. Other block bundles of a profile are still read.` };
    case "replace":
      return { tone: "info", text: `With today's lists, a rule of the bundle ${e.bundle} answers ${subject} with a replaced answer.` };
    case "scope":
      return { tone: "info", text: `With today's lists, the bundle ${e.bundle} puts ${subject} in a lookup's scope.` };
    default:
      return { tone: "info", text: `With today's lists, the bundle ${e.bundle} gives: ${typeof o === "string" ? o : JSON.stringify(o)}.` };
  }
}
