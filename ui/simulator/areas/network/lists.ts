// What this area reads of the lists: the versions of a bundle, and what its rules make of a name.
import type { Core } from "../../core";
import { FileAnswer, type Routes, type Schemas } from "../../routes";
import { listsRoutes } from "../lists";

const lists: Partial<Routes> = listsRoutes;

export interface Version {
  head: string;
  at: number;
}

/** The built versions of a bundle, newest first. Only bundles that block or allow reach a gateway. */
export function versionsOf(core: Core, bundle: string): Version[] {
  if (!core.config.bundles.has(bundle)) return [];
  const answer = lists["GET /bundles/{id}/versions"]?.(core, { path: { id: bundle }, query: { limit: "20" }, body: undefined, now: core.now() });
  if (!answer || answer instanceof FileAnswer) return [];
  return answer.items.map((v) => ({ head: v.head, at: Date.parse(v.published_at) })).sort((a, b) => b.at - a.at);
}

const WORDS = new Set<unknown>(["none", "exception", "block", "allow", "in_scope"]);
const isOutcome = (value: unknown): value is Schemas["MatcherOutcome"] =>
  WORDS.has(value) || (typeof value === "object" && value !== null && ("rewrite" in value || "host_mapping" in value));

export interface Asked {
  value: string;
  qtype: string;
  type: "name" | "address";
  profile: string;
  client?: string | null;
  source?: string | null;
}

/** What a bundle's rules make of a name or address, or why they can't be asked. */
export function explain(core: Core, bundle: string, asked: Asked): Schemas["BundleAnswer"] | Schemas["StepReason"] {
  if (!core.config.bundles.has(bundle)) return "missing";
  const answer = lists["GET /bundles/{id}/explain"]?.(core, {
    path: { id: bundle },
    query: {
      name: asked.value, qtype: asked.qtype, value_type: asked.type, profile: asked.profile,
      ...(asked.client ? { client: asked.client } : {}), ...(asked.source ? { source_addr: asked.source } : {}),
    },
    body: undefined,
    now: core.now(),
  });
  if (!answer || answer instanceof FileAnswer) return "unreadable";
  if (answer.partial) return "too_many_patterns";
  return {
    outcome: isOutcome(answer.outcome) ? answer.outcome : "none",
    matches: answer.matches, more_matches: 0, rewrite_order_unknown: answer.rewrite_order_unknown, built: answer.built,
  };
}
