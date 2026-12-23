import { ApiError } from "@/api/errors";

/** Where a feed's rules let something through (core's `feeds::attach::Place`). */
export type WidePlace =
  | { role: "allow"; bundle: string }
  | { role: "lookup_exclusion"; bundle: string; provider: string; profile: string | null };

/** An option of a feed that makes its rules cover subdomains (core's `ReachOption`). */
export type ReachOption = "domains_as" | "all_as_dns" | "important_all_as_dns";

/** Core's `409 subdomains_review` details: feeds that cover the subdomains of their names, and the places a save gives them. */
export interface SubdomainsReview {
  total: number;
  feeds: {
    feed: string;
    places: WidePlace[];
    options: ReachOption[];
    /** Null before the feed's first run, or without the option they are for. */
    names: { names: number; samples: string[] } | null;
    all_rules: { names: number; important: number; samples: string[]; important_samples: string[] } | null;
  }[];
}

type Ask = (review: SubdomainsReview) => Promise<boolean>;
let ask: Ask | null = null;

/** Sets who asks the operator (one dialog for the whole console); returns how to take it back. */
export function onSubdomainsReview(next: Ask): () => void {
  ask = next;
  return () => {
    if (ask === next) ask = null;
  };
}

/**
 * Sends a save. When core refuses it for a review of what subdomains it lets through, asks the
 * operator and sends exactly the same save again with their answer, so it needs no form of its own.
 */
export async function withSubdomainsReview<T>(send: (accepted: boolean) => Promise<T>): Promise<T> {
  try {
    return await send(false);
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== "subdomains_review" || !e.details || !ask) throw e;
    if (await ask(e.details as unknown as SubdomainsReview)) return send(true);
    throw new Error("Not saved. Turn off what makes the feed match subdomains, or accept them.", { cause: e });
  }
}
